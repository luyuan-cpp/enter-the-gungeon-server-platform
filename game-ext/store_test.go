package gameext

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEthicalMonetizationZeroCombatBonusAndPlatformGating(t *testing.T) {
	st, err := NewStore(filepath.Join(t.TempDir(), "state.json"), "sec")
	if err != nil {
		t.Fatal(err)
	}
	// Every SKU must strictly have combat_bonus == 0
	skusPC, bundlesPC, hidePC := st.CatalogForPlatform("pc")
	if hidePC || len(skusPC) == 0 || len(bundlesPC) == 0 {
		t.Fatalf("expected full cosmetic catalog on PC")
	}
	for _, s := range skusPC {
		if s.CombatBonus != 0 {
			t.Fatalf("SKU %s violated combat_bonus == 0", s.ID)
		}
	}

	// Domestic no-ISBN mini-game must physically hide all paid SKUs & bundles
	skusCN, bundlesCN, hideCN := st.CatalogForPlatform("minigame_cn")
	if !hideCN || len(bundlesCN) != 0 {
		t.Fatalf("expected minigame_cn to hide real-money IAP & bundles")
	}
	for _, s := range skusCN {
		if s.PriceCents > 0 {
			t.Fatalf("minigame_cn leaked paid SKU %s (%d cents)", s.ID, s.PriceCents)
		}
	}
}

func TestTrialReclaimBundle85QuoteAndGiftChargebackBitmap(t *testing.T) {
	st, err := NewStore(filepath.Join(t.TempDir(), "state.json"), "sec")
	if err != nil {
		t.Fatal(err)
	}
	p1 := st.LoginOrCreate("p1", "道长甲", "pc")
	st.LoginOrCreate("p2", "道长乙", "pc")

	// Free default pet granted automatically
	if p1.EquippedPetID != "pet_fortune_toad_free" {
		t.Fatalf("expected free default pet, got %s", p1.EquippedPetID)
	}

	// 1) 1-match trial started and automatically reclaimed on settlement
	acc, err := st.StartOneMatchTrial("p1", "skin_daoist_spring_robe")
	if err != nil || acc.TrialSkinID != "skin_daoist_spring_robe" {
		t.Fatalf("trial start failed: %+v err=%v", acc, err)
	}
	accAfter, reclaimed := st.ApplySettlement("p1", 100, 12, 3)
	if !reclaimed || accAfter.TrialSkinID != "" || accAfter.JournalExp <= 0 {
		t.Fatalf("expected trial reclaimed & journal exp gained, got %+v reclaimed=%v", accAfter, reclaimed)
	}

	// 2) Buy 1 item of bundle, then request 8.5折 missing-only quote
	if _, err := st.BuySKU("p1", "skin_daoist_spring_robe"); err != nil {
		t.Fatal(err)
	}
	q, err := st.QuoteBundle("p1", "bundle_spring_wealth_set")
	if err != nil {
		t.Fatal(err)
	}
	// Remaining 3 items: 2200 + 3000 + 1800 = 7000; 85% = 5950
	if q.OwnedCount != 1 || q.OriginalCents != 7000 || q.FinalPriceCents != 5950 {
		t.Fatalf("unexpected 8.5折 bundle quote: %+v", q)
	}
	// Simulate concurrent ownership mutation -> stale quote must be rejected
	if _, err := st.BuySKU("p1", "theme_red_lantern_hall"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.BuyQuotedBundle("p1", q.QuoteID, q.FinalPriceCents); err == nil {
		t.Fatal("expected stale quote rejection after ownership changed")
	}
	// Fresh re-quote succeeds cleanly (2200+3000 = 5200 * 0.85 = 4420)
	q2, err := st.QuoteBundle("p1", "bundle_spring_wealth_set")
	if err != nil || q2.FinalPriceCents != 4420 {
		t.Fatalf("unexpected re-quote: %+v err=%v", q2, err)
	}
	if _, err := st.BuyQuotedBundle("p1", q2.QuoteID, q2.FinalPriceCents); err != nil {
		t.Fatalf("bundle buy failed: %v", err)
	}

	// 3) Gift cosmetics to p2 (p2 already owns vfx_spring_firecracker independently)
	if _, err := st.BuySKU("p2", "vfx_spring_firecracker"); err != nil {
		t.Fatal(err)
	}
	gift, err := st.GiftCosmetics("p1", "p2", []string{"vfx_spring_firecracker", "pet_auspicious_pixiu"})
	if err != nil {
		t.Fatal(err)
	}
	// Only bit 1 (pet_auspicious_pixiu) should be set in revocation bitmap
	if gift.RevocationBitmap != 0b10 {
		t.Fatalf("expected revocation bitmap 0b10, got %b", gift.RevocationBitmap)
	}
	revoked, err := st.ProcessChargeback(gift.OrderID)
	if err != nil || len(revoked) != 1 || revoked[0] != "pet_auspicious_pixiu" {
		t.Fatalf("expected surgical revocation of only gifted pet, got %v err=%v", revoked, err)
	}
	p2Now, _ := st.GetAccount("p2")
	if !hasString(p2Now.OwnedSKUs, "vfx_spring_firecracker") || hasString(p2Now.OwnedSKUs, "pet_auspicious_pixiu") {
		t.Fatalf("chargeback damaged unrelated owned SKU or failed to remove gifted SKU: %v", p2Now.OwnedSKUs)
	}
}

func TestSixCharPveTemplateAndHTTPSettlementSignature(t *testing.T) {
	srv, err := NewPlatformServer(ServerConfig{
		AuthMode:     "sandbox",
		PayMode:      "sandbox",
		TicketSecret: "shared-secret",
		DataFilePath: filepath.Join(t.TempDir(), "http_state.json"),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Create custom PVE template with out-of-range easy sliders -> server clamps & caps reward ratio
	tpl, err := srv.store.CreatePveTemplate("p1", PveTemplate{
		Name:            "爆竹狂欢房",
		Personality:     "trickster",
		EnemyHPScale:    0.1,  // clamped to 0.6
		EnemySpeedScale: 0.2,  // clamped to 0.7
		SpawnRateScale:  0.3,  // clamped to 0.6
		FeintFrequency:  0.8,
		EnableLLM:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(tpl.Code) != 6 || tpl.EnemyHPScale != 0.6 || tpl.RewardCapRatio >= 1.0 {
		t.Fatalf("unexpected clamped 6-char template: %+v", tpl)
	}

	// Verify signed settlement callback
	srv.store.LoginOrCreate("p1", "Dao1", "pc")
	_, _ = srv.store.StartOneMatchTrial("p1", "pet_auspicious_pixiu")

	body := []byte(`{"room_id":"room_1","result":"victory","players":[{"account_id":"p1","kills":9,"coins":120,"synergies":2}]}`)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/battle/settlement", bytes.NewReader(body))
	mac := hmac.New(sha256.New, []byte("shared-secret"))
	mac.Write(body)
	req.Header.Set("X-Battle-Signature", hex.EncodeToString(mac.Sum(nil)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 signed settlement, got %v err=%v", resp, err)
	}
	resp.Body.Close()

	// Invalid signature must fail with 401
	reqBad, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/battle/settlement", bytes.NewReader(body))
	reqBad.Header.Set("X-Battle-Signature", "bad-sig")
	respBad, err := http.DefaultClient.Do(reqBad)
	if err != nil || respBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad settlement signature, got %v err=%v", respBad, err)
	}
	respBad.Body.Close()

	// Duplicate settlement replay must be idempotent (no double credit)
	accBefore, _ := srv.store.GetAccount("p1")
	reqDup, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/battle/settlement", bytes.NewReader(body))
	reqDup.Header.Set("X-Battle-Signature", hex.EncodeToString(mac.Sum(nil)))
	respDup, err := http.DefaultClient.Do(reqDup)
	if err != nil || respDup.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on idempotent settlement replay, got %v err=%v", respDup, err)
	}
	respDup.Body.Close()
	accAfter, _ := srv.store.GetAccount("p1")
	if accAfter.Coins != accBefore.Coins {
		t.Fatalf("settlement replay double-credited coins: before=%d after=%d", accBefore.Coins, accAfter.Coins)
	}
}

func TestProdChannelAuthPayWebhookAdFreeJournalCelebrationAndCloudSave(t *testing.T) {
	// Mock WeChat jscode2session & Steam ISteamUserAuth
	mockWX := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"openid": "wx_openid_888", "errcode": 0})
	}))
	defer mockWX.Close()
	mockSteam := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"response": map[string]any{
				"params": map[string]any{"result": "OK", "steamid": "76561198000000001"},
			},
		})
	}))
	defer mockSteam.Close()

	statePath := filepath.Join(t.TempDir(), "prod_state.json")
	srv, err := NewPlatformServer(ServerConfig{
		AuthMode:        "prod",
		PayMode:         "prod",
		AdRewardEnabled: true,
		TicketSecret:    "prod-ticket-secret",
		DataFilePath:    statePath,
		ChannelCreds: ChannelCredentials{
			WXAppID:          "wx_app",
			WXAppSecret:      "wx_sec",
			WXAuthURL:        mockWX.URL,
			SteamWebAPIKey:   "steam_key",
			SteamAppID:       "480",
			SteamAuthURL:     mockSteam.URL,
			PayWebhookSecret: "pay-wh-secret",
			AdCallbackSecret: "ad-cb-secret",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1) Prod WeChat login succeeds via jscode2session
	resp, err := http.Post(ts.URL+"/api/auth/login", "application/json",
		bytes.NewBufferString(`{"platform":"minigame_global","channel":"wx","channel_token":"valid_code","nickname":"小游戏道友"}`))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 prod wx login, got %v err=%v", resp, err)
	}
	var wxLogin struct {
		OK        bool   `json:"ok"`
		AccountID string `json:"account_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&wxLogin)
	resp.Body.Close()
	if !wxLogin.OK || wxLogin.AccountID != "wx_wx_openid_888" {
		t.Fatalf("unexpected prod wx login: %+v", wxLogin)
	}

	// 2) Prod Steam login succeeds via ISteamUserAuth
	respSteam, err := http.Post(ts.URL+"/api/auth/login", "application/json",
		bytes.NewBufferString(`{"platform":"pc","channel":"steam","channel_token":"steam_ticket_abc","nickname":"Steam道长"}`))
	if err != nil || respSteam.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 prod steam login, got %v err=%v", respSteam, err)
	}
	respSteam.Body.Close()

	// 3) Idempotent Pay Order + signed webhook paid -> redelivery -> refund rollback
	ord1, reused1, err := srv.store.CreatePayOrder(wxLogin.AccountID, "pass_ad_free_forever", "wx", "idem_001")
	if err != nil || reused1 {
		t.Fatalf("order create failed: %v reused=%v", err, reused1)
	}
	ord2, reused2, err := srv.store.CreatePayOrder(wxLogin.AccountID, "pass_ad_free_forever", "wx", "idem_001")
	if err != nil || !reused2 || ord2.OrderID != ord1.OrderID {
		t.Fatalf("expected idempotent order reuse, got ord2=%+v reused=%v", ord2, reused2)
	}

	paidBody, _ := json.Marshal(map[string]any{"order_id": ord1.OrderID, "event_type": "paid", "channel_tx_id": "tx_001"})
	reqPaid, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/pay/webhook", bytes.NewReader(paidBody))
	reqPaid.Header.Set("X-Pay-Signature", SignHMACSignature("pay-wh-secret", paidBody))
	resPaid, err := http.DefaultClient.Do(reqPaid)
	if err != nil || resPaid.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 signed paid webhook, got %v err=%v", resPaid, err)
	}
	resPaid.Body.Close()

	// Permanent Ad-Free card is now active -> ad reward skips token verification cleanly!
	adResp, err := http.Post(ts.URL+"/api/ads/reward", "application/json",
		bytes.NewBufferString(`{"account_id":"`+wxLogin.AccountID+`","placement":"lobby_lantern"}`))
	if err != nil || adResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 ad-free bypass reward, got %v err=%v", adResp, err)
	}
	var adData struct {
		OK              bool `json:"ok"`
		SkippedByAdCard bool `json:"skipped_by_ad_card"`
		CombatBonus     int  `json:"combat_bonus"`
	}
	_ = json.NewDecoder(adResp.Body).Decode(&adData)
	adResp.Body.Close()
	if !adData.OK || !adData.SkippedByAdCard || adData.CombatBonus != 0 {
		t.Fatalf("unexpected ad-free reward response: %+v", adData)
	}

	// Refund webhook revokes the ad-free card cleanly
	refBody, _ := json.Marshal(map[string]any{"order_id": ord1.OrderID, "event_type": "refund"})
	reqRef, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/pay/webhook", bytes.NewReader(refBody))
	reqRef.Header.Set("X-Pay-Signature", SignHMACSignature("pay-wh-secret", refBody))
	resRef, err := http.DefaultClient.Do(reqRef)
	if err != nil || resRef.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 refund webhook, got %v err=%v", resRef, err)
	}
	resRef.Body.Close()
	accRef, _ := srv.store.GetAccount(wxLogin.AccountID)
	if accRef.AdFreePermanent {
		t.Fatal("expected refund webhook to revoke AdFreePermanent")
	}

	// 4) Never-expiring Journal shelf switch & claim free track
	if _, err := srv.store.SwitchJournalVolume(wxLogin.AccountID, "vol2_wealth_treasury"); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.ClaimJournalReward(wxLogin.AccountID, "vol2_wealth_treasury", 1, "free"); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.ClaimJournalReward(wxLogin.AccountID, "vol2_wealth_treasury", 1, "premium"); err == nil {
		t.Fatal("expected unowned premium journal track to be denied")
	}

	// 5) Celebration prop weekly cap
	for i := 0; i < MaxWeeklyCelebrations; i++ {
		if _, err := srv.store.TriggerRoomCelebration(wxLogin.AccountID, "room_1", "prop_spring_firecrackers"); err != nil {
			t.Fatalf("celebration %d failed: %v", i, err)
		}
	}
	if _, err := srv.store.TriggerRoomCelebration(wxLogin.AccountID, "room_1", "prop_spring_firecrackers"); err == nil {
		t.Fatal("expected weekly celebration cap enforcement")
	}

	// 6) Cloud save HMAC integrity & WAL reload durability
	slot, err := srv.store.SaveCloudRun(wxLogin.AccountID, "solo_slot_1", `{"wave":3,"hp":95,"weapon_tier":2}`)
	if err != nil || slot.ChecksumHex == "" {
		t.Fatalf("cloud save failed: %v", err)
	}
	loaded, err := srv.store.LoadCloudRun(wxLogin.AccountID, "solo_slot_1")
	if err != nil || loaded.PayloadJSON != `{"wave":3,"hp":95,"weapon_tier":2}` {
		t.Fatalf("cloud load mismatch: %+v err=%v", loaded, err)
	}
	// Verify WAL recovery when snapshot file is deleted
	_ = os.Remove(statePath)
	reloaded, err := NewStore(statePath, "prod-ticket-secret")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reloaded.GetAccount(wxLogin.AccountID); !ok {
		t.Fatal("expected WAL replay to recover account after snapshot removal")
	}
}

func TestRS256JWKSVerificationAndProdDefaultSecretFailFast(t *testing.T) {
	// SEC-002: prod mode must fail fast if TicketSecret is left at default
	if _, err := NewPlatformServer(ServerConfig{AuthMode: "prod", TicketSecret: "change-me-in-prod"}); err == nil {
		t.Fatal("expected prod startup failure on default ticket secret")
	}

	// SEC-001: real RSA-2048 keypair + mock Apple JWKS server -> valid RS256 JWT passes, forged fails
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	nB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes())
	eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes())
	mockJWKS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{
				{"kty": "RSA", "kid": "apple-kid-1", "n": nB64, "e": eB64},
			},
		})
	}))
	defer mockJWKS.Close()

	srv, err := NewPlatformServer(ServerConfig{
		AuthMode:     "prod",
		TicketSecret: "strong-random-prod-secret",
		DataFilePath: filepath.Join(t.TempDir(), "jwks_state.json"),
		ChannelCreds: ChannelCredentials{
			AppleIssuerID: "apple_team_issuer",
			AppleJWKSURL:  mockJWKS.URL,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	signJWT := func(sub string, exp int64, tamper bool) string {
		h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"apple-kid-1"}`))
		cBytes, _ := json.Marshal(map[string]any{"sub": sub, "exp": exp})
		c := base64.RawURLEncoding.EncodeToString(cBytes)
		signingInput := h + "." + c
		sum := sha256.Sum256([]byte(signingInput))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
		if tamper {
			sig[0] ^= 0xFF
		}
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	validToken := signJWT("apple_user_999", time.Now().Add(time.Hour).Unix(), false)
	respOK, err := http.Post(ts.URL+"/api/auth/login", "application/json",
		bytes.NewBufferString(`{"platform":"mobile","channel":"apple","channel_token":"`+validToken+`","nickname":"苹果道长"}`))
	if err != nil || respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid RS256 Apple JWT, got %v err=%v", respOK, err)
	}
	respOK.Body.Close()

	forgedToken := signJWT("apple_user_999", time.Now().Add(time.Hour).Unix(), true)
	respBad, err := http.Post(ts.URL+"/api/auth/login", "application/json",
		bytes.NewBufferString(`{"platform":"mobile","channel":"apple","channel_token":"`+forgedToken+`","nickname":"伪造者"}`))
	if err != nil || respBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for tampered RS256 JWT, got %v err=%v", respBad, err)
	}
	respBad.Body.Close()
}
