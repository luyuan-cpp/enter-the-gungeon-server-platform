package gameext

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type ServerConfig struct {
	Addr                string
	AuthMode            string // "sandbox" | "prod"
	PayMode             string // "sandbox" | "prod"
	AdRewardEnabled     bool   // Default false; gated by platform & ad-free card
	CORSAllowedOrigins  string
	TicketSecret        string
	BattleServerURL     string
	DataFilePath        string
	RateLimitIPRPS      float64
	RateLimitAccountRPS float64
	ChannelCreds        ChannelCredentials
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*tokenBucket
	rps     float64
	burst   float64
}

func NewRateLimiter(rps float64) *RateLimiter {
	if rps <= 0 {
		rps = 30
	}
	return &RateLimiter{
		buckets: make(map[string]*tokenBucket),
		rps:     rps,
		burst:   rps * 2,
	}
}

func (rl *RateLimiter) Allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	b, ok := rl.buckets[key]
	if !ok {
		rl.buckets[key] = &tokenBucket{tokens: rl.burst - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	b.tokens += elapsed * rl.rps
	if b.tokens > rl.burst {
		b.tokens = rl.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens -= 1
	return true
}

type PlatformServer struct {
	cfg          ServerConfig
	store        *Store
	authVerifier *ChannelAuthVerifier
	ipLimiter    *RateLimiter
	accLimiter   *RateLimiter
}

func NewPlatformServer(cfg ServerConfig) (*PlatformServer, error) {
	if cfg.AuthMode == "" {
		cfg.AuthMode = "sandbox"
	}
	if cfg.PayMode == "" {
		cfg.PayMode = "sandbox"
	}
	if cfg.CORSAllowedOrigins == "" {
		cfg.CORSAllowedOrigins = "*"
	}
	if cfg.TicketSecret == "" {
		cfg.TicketSecret = "change-me-in-prod"
	}
	if (strings.EqualFold(cfg.AuthMode, "prod") || strings.EqualFold(cfg.PayMode, "prod")) && cfg.TicketSecret == "change-me-in-prod" {
		return nil, errors.New("insecure_default_ticket_secret_forbidden_in_prod")
	}
	if cfg.RateLimitIPRPS <= 0 {
		cfg.RateLimitIPRPS = 30
	}
	if cfg.RateLimitAccountRPS <= 0 {
		cfg.RateLimitAccountRPS = 15
	}
	st, err := NewStore(cfg.DataFilePath, cfg.TicketSecret)
	if err != nil {
		return nil, err
	}
	return &PlatformServer{
		cfg:          cfg,
		store:        st,
		authVerifier: NewChannelAuthVerifier(cfg.AuthMode, cfg.ChannelCreds),
		ipLimiter:    NewRateLimiter(cfg.RateLimitIPRPS),
		accLimiter:   NewRateLimiter(cfg.RateLimitAccountRPS),
	}, nil
}

func (p *PlatformServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", p.handleHealth)
	mux.HandleFunc("/api/auth/login", p.handleLogin)
	mux.HandleFunc("/api/shop/catalog", p.handleCatalog)
	mux.HandleFunc("/api/shop/trial", p.handleTrial)
	mux.HandleFunc("/api/shop/buy", p.handleBuySKU)
	mux.HandleFunc("/api/shop/bundle/quote", p.handleBundleQuote)
	mux.HandleFunc("/api/shop/bundle/buy", p.handleBundleBuy)
	mux.HandleFunc("/api/shop/gift", p.handleGift)
	mux.HandleFunc("/api/shop/chargeback", p.handleChargeback)
	mux.HandleFunc("/api/pay/create-order", p.handleCreatePayOrder)
	mux.HandleFunc("/api/pay/webhook", p.handlePayWebhook)
	mux.HandleFunc("/api/ads/reward", p.handleAdReward)
	mux.HandleFunc("/api/journal/state", p.handleJournalState)
	mux.HandleFunc("/api/journal/switch", p.handleJournalSwitch)
	mux.HandleFunc("/api/journal/claim", p.handleJournalClaim)
	mux.HandleFunc("/api/social/celebrate", p.handleRoomCelebrate)
	mux.HandleFunc("/api/cloud/save", p.handleCloudSave)
	mux.HandleFunc("/api/cloud/load", p.handleCloudLoad)
	mux.HandleFunc("/api/audit/recent", p.handleAuditRecent)
	mux.HandleFunc("/api/pve/templates", p.handleCreateTemplate)
	mux.HandleFunc("/api/pve/templates/", p.handleGetTemplate)
	mux.HandleFunc("/api/battle/create-room", p.handleCreateBattleRoom)
	mux.HandleFunc("/api/battle/rooms", p.handleListBattleRooms)
	mux.HandleFunc("/api/battle/quickmatch", p.handleQuickMatch)
	mux.HandleFunc("/api/battle/join-ticket", p.handleJoinTicket)
	mux.HandleFunc("/api/battle/settlement", p.handleSettlement)
	return p.withCORSAndRateLimit(mux)
}

func (p *PlatformServer) withCORSAndRateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", p.cfg.CORSAllowedOrigins)
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Account-Id, X-Battle-Signature, X-Pay-Signature, X-Admin-Secret")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		ip := extractClientIP(r)
		if !p.ipLimiter.Allow(ip) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "ip_rate_limited"})
			return
		}
		if acc := strings.TrimSpace(r.Header.Get("X-Account-Id")); acc != "" && !p.accLimiter.Allow(acc) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "account_rate_limited"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (p *PlatformServer) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"service":           "server-platform-game-ext",
		"auth_mode":         p.cfg.AuthMode,
		"pay_mode":          p.cfg.PayMode,
		"ad_reward_enabled": p.cfg.AdRewardEnabled,
	})
}

func (p *PlatformServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var req struct {
		AccountID    string `json:"account_id"`
		Nickname     string `json:"nickname"`
		Platform     string `json:"platform"`
		Channel      string `json:"channel"`
		ChannelToken string `json:"channel_token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	channel := req.Channel
	if channel == "" {
		channel = req.Platform
	}
	resolvedID, err := p.authVerifier.Verify(r.Context(), channel, req.AccountID, req.ChannelToken)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	acc := p.store.LoginOrCreate(resolvedID, req.Nickname, req.Platform)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                    true,
		"account_id":            acc.AccountID,
		"nickname":              acc.Nickname,
		"platform":              acc.Platform,
		"coins":                 acc.Coins,
		"equipped_skin_id":      acc.EquippedSkinID,
		"equipped_pet_id":       acc.EquippedPetID,
		"owned_skus":            acc.OwnedSKUs,
		"ad_free_permanent":     acc.AdFreePermanent,
		"journal_exp":           acc.JournalExp,
		"active_journal_volume": acc.ActiveJournalVolume,
	})
}

func (p *PlatformServer) handleCatalog(w http.ResponseWriter, r *http.Request) {
	platform := r.URL.Query().Get("platform")
	if platform == "" {
		platform = "pc"
	}
	skus, bundles, hideIAP := p.store.CatalogForPlatform(platform)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"platform":          platform,
		"real_money_hidden": hideIAP,
		"ad_reward_enabled": p.cfg.AdRewardEnabled && (strings.HasPrefix(platform, "minigame") || platform == "webgl"),
		"skus":              skus,
		"bundles":           bundles,
	})
}

func (p *PlatformServer) handleTrial(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var req struct {
		AccountID string `json:"account_id"`
		SKUID     string `json:"sku_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	acc, err := p.store.StartOneMatchTrial(req.AccountID, req.SKUID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"account_id":    acc.AccountID,
		"trial_skin_id": acc.TrialSkinID,
		"trial_pet_id":  acc.TrialPetID,
	})
}

func (p *PlatformServer) handleBuySKU(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var req struct {
		AccountID string `json:"account_id"`
		SKUID     string `json:"sku_id"`
		Receipt   string `json:"receipt"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	if p.cfg.PayMode == "prod" && strings.TrimSpace(req.Receipt) == "" {
		writeJSON(w, http.StatusPaymentRequired, map[string]any{"ok": false, "error": "store_receipt_required_in_prod"})
		return
	}
	acc, err := p.store.BuySKU(req.AccountID, req.SKUID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"account_id":        acc.AccountID,
		"owned_skus":        acc.OwnedSKUs,
		"ad_free_permanent": acc.AdFreePermanent,
	})
}

func (p *PlatformServer) handleCreatePayOrder(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var req struct {
		AccountID      string `json:"account_id"`
		SKUID          string `json:"sku_id"`
		Channel        string `json:"channel"`
		IdempotencyKey string `json:"idempotency_key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	ord, reused, err := p.store.CreatePayOrder(req.AccountID, req.SKUID, req.Channel, req.IdempotencyKey)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":              true,
		"order_id":        ord.OrderID,
		"sku_id":          ord.SKUID,
		"amount_cents":    ord.AmountCents,
		"status":          ord.Status,
		"idempotent_hit":  reused,
		"pay_mode":        p.cfg.PayMode,
	})
}

func (p *PlatformServer) handlePayWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 32768))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "read_failed"})
		return
	}
	secret := p.cfg.ChannelCreds.PayWebhookSecret
	if secret == "" && p.cfg.PayMode != "prod" {
		secret = p.cfg.TicketSecret
	}
	sig := r.Header.Get("X-Pay-Signature")
	if !VerifyHMACSignature(secret, raw, sig) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "invalid_pay_webhook_signature"})
		return
	}
	var req struct {
		OrderID     string `json:"order_id"`
		EventType   string `json:"event_type"` // "paid" | "redeliver" | "refund" | "chargeback"
		ChannelTxID string `json:"channel_tx_id"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	ord, already, err := p.store.ProcessPayWebhook(req.OrderID, req.EventType, req.ChannelTxID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"order_id":          ord.OrderID,
		"status":            ord.Status,
		"already_processed": already,
	})
}

func (p *PlatformServer) handleAdReward(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var req struct {
		AccountID       string `json:"account_id"`
		Placement       string `json:"placement"`
		AdCallbackToken string `json:"ad_callback_token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	acc, exists := p.store.GetAccount(req.AccountID)
	if !exists {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "account_not_found"})
		return
	}
	// Permanent ad-free card bypasses ad token check; otherwise prod mode requires signed callback token.
	if !acc.AdFreePermanent && p.cfg.PayMode == "prod" {
		if !VerifyHMACSignature(p.cfg.ChannelCreds.AdCallbackSecret, []byte(req.AccountID+":"+req.Placement), req.AdCallbackToken) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "invalid_ad_callback_token"})
			return
		}
	}
	coins, remaining, skippedByCard, err := p.store.ClaimRewardedAd(req.AccountID, req.Placement, p.cfg.AdRewardEnabled)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"reward_coins":        coins,
		"combat_bonus":        0,
		"weekly_remaining":    remaining,
		"skipped_by_ad_card":  skippedByCard,
	})
}

func (p *PlatformServer) handleJournalState(w http.ResponseWriter, r *http.Request) {
	accountID := strings.TrimSpace(r.URL.Query().Get("account_id"))
	volID, exp, lvl, vols, prem, claimed, err := p.store.GetJournalState(accountID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                       true,
		"active_volume_id":         volID,
		"journal_exp":              exp,
		"level":                    lvl,
		"never_expires":            true,
		"volumes":                  vols,
		"unlocked_premium_volumes": prem,
		"claimed_keys":             claimed,
	})
}

func (p *PlatformServer) handleJournalSwitch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var req struct {
		AccountID string `json:"account_id"`
		VolumeID  string `json:"volume_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	acc, err := p.store.SwitchJournalVolume(req.AccountID, req.VolumeID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "active_volume_id": acc.ActiveJournalVolume})
}

func (p *PlatformServer) handleJournalClaim(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var req struct {
		AccountID string `json:"account_id"`
		VolumeID  string `json:"volume_id"`
		Level     int    `json:"level"`
		Track     string `json:"track"` // "free" | "premium"
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	coins, err := p.store.ClaimJournalReward(req.AccountID, req.VolumeID, req.Level, req.Track)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "reward_coins": coins, "combat_bonus": 0})
}

func (p *PlatformServer) handleRoomCelebrate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var req struct {
		AccountID string `json:"account_id"`
		RoomID    string `json:"room_id"`
		PropID    string `json:"prop_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	rem, err := p.store.TriggerRoomCelebration(req.AccountID, req.RoomID, req.PropID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"room_id":          req.RoomID,
		"prop_id":          req.PropID,
		"team_shared":      true,
		"combat_bonus":     0,
		"weekly_remaining": rem,
	})
}

func (p *PlatformServer) handleCloudSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var req struct {
		AccountID   string `json:"account_id"`
		SlotKey     string `json:"slot_key"`
		PayloadJSON string `json:"payload_json"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxCloudSaveBytes+2048)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	slot, err := p.store.SaveCloudRun(req.AccountID, req.SlotKey, req.PayloadJSON)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "slot_key": slot.SlotKey, "checksum_hex": slot.ChecksumHex, "updated_at": slot.UpdatedAt})
}

func (p *PlatformServer) handleCloudLoad(w http.ResponseWriter, r *http.Request) {
	accountID := strings.TrimSpace(r.URL.Query().Get("account_id"))
	slotKey := strings.TrimSpace(r.URL.Query().Get("slot_key"))
	slot, err := p.store.LoadCloudRun(accountID, slotKey)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "slot_key": slot.SlotKey, "payload_json": slot.PayloadJSON, "updated_at": slot.UpdatedAt})
}

func (p *PlatformServer) handleAuditRecent(w http.ResponseWriter, r *http.Request) {
	if p.cfg.AuthMode == "prod" {
		if p.cfg.ChannelCreds.AdminAuditSecret == "" || r.Header.Get("X-Admin-Secret") != p.cfg.ChannelCreds.AdminAuditSecret {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "admin_secret_required"})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "events": p.store.RecentAuditEvents(50)})
}

func (p *PlatformServer) handleBundleQuote(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var req struct {
		AccountID string `json:"account_id"`
		BundleID  string `json:"bundle_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	q, err := p.store.QuoteBundle(req.AccountID, req.BundleID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"quote_id":          q.QuoteID,
		"bundle_id":         q.BundleID,
		"missing_sku_ids":   q.MissingSKUIDs,
		"owned_count":       q.OwnedCount,
		"original_cents":    q.OriginalCents,
		"final_price_cents": q.FinalPriceCents,
		"expires_at":        q.ExpiresAt,
	})
}

func (p *PlatformServer) handleBundleBuy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var req struct {
		AccountID          string `json:"account_id"`
		QuoteID            string `json:"quote_id"`
		ExpectedPriceCents int    `json:"expected_price_cents"`
		Receipt            string `json:"receipt"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	if p.cfg.PayMode == "prod" && strings.TrimSpace(req.Receipt) == "" {
		writeJSON(w, http.StatusPaymentRequired, map[string]any{"ok": false, "error": "store_receipt_required_in_prod"})
		return
	}
	acc, err := p.store.BuyQuotedBundle(req.AccountID, req.QuoteID, req.ExpectedPriceCents)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"account_id": acc.AccountID,
		"owned_skus": acc.OwnedSKUs,
	})
}

func (p *PlatformServer) handleGift(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var req struct {
		SenderID    string   `json:"sender_id"`
		RecipientID string   `json:"recipient_id"`
		SKUIDs      []string `json:"sku_ids"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	order, err := p.store.GiftCosmetics(req.SenderID, req.RecipientID, req.SKUIDs)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"order_id":          order.OrderID,
		"revocation_bitmap": order.RevocationBitmap,
		"sku_ids":           order.SKUIDs,
	})
}

func (p *PlatformServer) handleChargeback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var req struct {
		OrderID string `json:"order_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	reclaimed, err := p.store.ProcessChargeback(req.OrderID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"order_id":     req.OrderID,
		"revoked_skus": reclaimed,
	})
}

func (p *PlatformServer) handleCreateTemplate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var req PveTemplate
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	tpl, err := p.store.CreatePveTemplate(req.CreatorID, req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":                true,
		"code":              tpl.Code,
		"name":              tpl.Name,
		"personality":       tpl.Personality,
		"enemy_hp_scale":    tpl.EnemyHPScale,
		"enemy_speed_scale": tpl.EnemySpeedScale,
		"spawn_rate_scale":  tpl.SpawnRateScale,
		"feint_frequency":   tpl.FeintFrequency,
		"enable_llm":        tpl.EnableLLM,
		"enable_easter_egg": tpl.EnableEasterEgg,
		"reward_cap_ratio":  tpl.RewardCapRatio,
	})
}

func (p *PlatformServer) handleGetTemplate(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimPrefix(r.URL.Path, "/api/pve/templates/")
	tpl, ok := p.store.GetPveTemplate(code)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "template_not_found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"code":              tpl.Code,
		"name":              tpl.Name,
		"personality":       tpl.Personality,
		"enemy_hp_scale":    tpl.EnemyHPScale,
		"enemy_speed_scale": tpl.EnemySpeedScale,
		"spawn_rate_scale":  tpl.SpawnRateScale,
		"feint_frequency":   tpl.FeintFrequency,
		"enable_llm":        tpl.EnableLLM,
		"enable_easter_egg": tpl.EnableEasterEgg,
		"reward_cap_ratio":  tpl.RewardCapRatio,
	})
}

func (p *PlatformServer) handleCreateBattleRoom(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var req struct {
		HostAccountID string `json:"host_account_id"`
		MaxPlayers    int    `json:"max_players"`
		TemplateCode  string `json:"template_code"`
		ThemeID       string `json:"theme_id"`
		SharedDLCID   string `json:"shared_dlc_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	tpl, ok := p.store.GetPveTemplate(req.TemplateCode)
	if !ok {
		tpl, _ = p.store.GetPveTemplate("STD001")
	}
	if p.cfg.BattleServerURL == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "battle_server_url_unconfigured"})
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"host_account_id": req.HostAccountID,
		"max_players":     req.MaxPlayers,
		"theme_id":        req.ThemeID,
		"shared_dlc_id":   req.SharedDLCID,
		"template":        tpl,
	})
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Post(strings.TrimRight(p.cfg.BattleServerURL, "/")+"/battle/rooms", "application/json", bytes.NewReader(payload))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32768))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

func (p *PlatformServer) handleListBattleRooms(w http.ResponseWriter, r *http.Request) {
	if p.cfg.BattleServerURL == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "battle_server_url_unconfigured"})
		return
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(strings.TrimRight(p.cfg.BattleServerURL, "/") + "/battle/rooms")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32768))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

func (p *PlatformServer) handleQuickMatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var req struct {
		AccountID    string `json:"account_id"`
		MaxPlayers   int    `json:"max_players"`
		TemplateCode string `json:"template_code"`
		ThemeID      string `json:"theme_id"`
		HeroID       string `json:"hero_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	if req.HeroID != "" {
		p.store.SetHero(req.AccountID, req.HeroID)
	}
	if p.cfg.BattleServerURL == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "battle_server_url_unconfigured"})
		return
	}
	tpl, ok := p.store.GetPveTemplate(req.TemplateCode)
	if !ok {
		tpl, _ = p.store.GetPveTemplate("STD001")
	}
	payload, _ := json.Marshal(map[string]any{
		"account_id":    req.AccountID,
		"max_players":   req.MaxPlayers,
		"theme_id":      req.ThemeID,
		"template_code": req.TemplateCode,
		"template":      tpl,
	})
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Post(strings.TrimRight(p.cfg.BattleServerURL, "/")+"/battle/quickmatch", "application/json", bytes.NewReader(payload))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	defer resp.Body.Close()
	var qm struct {
		OK           bool   `json:"ok"`
		RoomID       string `json:"room_id"`
		JoinedOpen   bool   `json:"joined_open"`
		PlayerCount  int    `json:"player_count"`
		MaxPlayers   int    `json:"max_players"`
		TemplateCode string `json:"template_code"`
		Error        string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32768)).Decode(&qm); err != nil || !qm.OK {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": "quickmatch_failed"})
		return
	}
	role := "member"
	if !qm.JoinedOpen {
		role = "host"
	}
	ticket, err := p.store.SignBattleTicket(req.AccountID, qm.RoomID, role)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"room_id":       qm.RoomID,
		"joined_open":   qm.JoinedOpen,
		"player_count":  qm.PlayerCount,
		"max_players":   qm.MaxPlayers,
		"template_code": qm.TemplateCode,
		"ticket":        ticket,
	})
}

func (p *PlatformServer) handleJoinTicket(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var req struct {
		AccountID string `json:"account_id"`
		RoomID    string `json:"room_id"`
		Role      string `json:"role"`
		HeroID    string `json:"hero_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	if req.HeroID != "" {
		p.store.SetHero(req.AccountID, req.HeroID)
	}
	if req.Role == "" {
		req.Role = "member"
	}
	ticket, err := p.store.SignBattleTicket(req.AccountID, req.RoomID, req.Role)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"room_id": req.RoomID,
		"ticket":  ticket,
	})
}

func (p *PlatformServer) handleSettlement(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 65536))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "read_failed"})
		return
	}
	sig := r.Header.Get("X-Battle-Signature")
	if !p.store.VerifySettlementSignature(raw, sig) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "invalid_settlement_signature"})
		return
	}
	var report struct {
		SettlementID string `json:"settlement_id"`
		RoomID       string `json:"room_id"`
		Result       string `json:"result"`
		Players      []struct {
			AccountID string `json:"account_id"`
			Kills     int    `json:"kills"`
			Coins     int    `json:"coins"`
			Synergies int    `json:"synergies"`
		} `json:"players"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_json"})
		return
	}
	dedupKey := report.SettlementID
	if dedupKey == "" {
		dedupKey = report.RoomID
	}
	if p.store.MarkSettlementProcessed(dedupKey) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                true,
			"room_id":           report.RoomID,
			"already_processed": true,
			"trials_reclaimed":  0,
		})
		return
	}
	reclaimedCount := 0
	for _, pl := range report.Players {
		if _, reclaimed := p.store.ApplySettlement(pl.AccountID, pl.Coins, pl.Kills, pl.Synergies); reclaimed {
			reclaimedCount++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"room_id":           report.RoomID,
		"already_processed": false,
		"trials_reclaimed":  reclaimedCount,
	})
}

func extractClientIP(r *http.Request) string {
	if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); realIP != "" {
		return realIP
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
