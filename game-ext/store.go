package gameext

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// All client-facing payloads strictly use flat structs/slices for Unity JsonUtility compatibility.

const (
	MaxWeeklyAdRewards    = 7
	MaxWeeklyCelebrations = 10
	MaxCloudSaveBytes     = 16384
)

type SKU struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Category       string `json:"category"` // "skin" | "vfx" | "pet" | "theme" | "ad_free" | "journal" | "dlc" | "drop_skin" | "choice_box" | "card_bg"
	Tier           string `json:"tier"`     // "icebreaker" | "bundle_item" | "b2p_dlc"
	PriceCents     int    `json:"price_cents"`
	CombatBonus    int    `json:"combat_bonus"` // HARD INVARIANT: MUST ALWAYS BE 0
	TrialEligible  bool   `json:"trial_eligible"`
	HostShared     bool   `json:"host_shared"`
	PreviewArtPath string `json:"preview_art_path"`
}

type BundleDef struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	ItemSKUIDs      []string `json:"item_sku_ids"`
	DiscountPercent int      `json:"discount_percent"` // 15 => 8.5折
	PreviewArtPath  string   `json:"preview_art_path"`
}

type BundleQuote struct {
	QuoteID         string   `json:"quote_id"`
	AccountID       string   `json:"account_id"`
	BundleID        string   `json:"bundle_id"`
	MissingSKUIDs   []string `json:"missing_sku_ids"`
	OwnedCount      int      `json:"owned_count"`
	OriginalCents   int      `json:"original_cents"`
	FinalPriceCents int      `json:"final_price_cents"`
	OwnershipDigest string   `json:"ownership_digest"`
	ExpiresAt       int64    `json:"expires_at"`
}

type PayOrder struct {
	OrderID        string `json:"order_id"`
	IdempotencyKey string `json:"idempotency_key"`
	AccountID      string `json:"account_id"`
	SKUID          string `json:"sku_id"`
	Channel        string `json:"channel"`
	AmountCents    int    `json:"amount_cents"`
	Status         string `json:"status"` // "pending" | "paid" | "refunded"
	ChannelTxID    string `json:"channel_tx_id"`
	CreatedAt      int64  `json:"created_at"`
	UpdatedAt      int64  `json:"updated_at"`
}

type GiftOrder struct {
	OrderID          string   `json:"order_id"`
	SenderID         string   `json:"sender_id"`
	RecipientID      string   `json:"recipient_id"`
	SKUIDs           []string `json:"sku_ids"`
	RevocationBitmap uint64   `json:"revocation_bitmap"` // bit i == 1 means SKUIDs[i] still active from this gift
	Refunded         bool     `json:"refunded"`
	CreatedAt        int64    `json:"created_at"`
}

type JournalVolumeDef struct {
	ID              string `json:"id"`
	Title           string `json:"title"`
	PremiumSKUID    string `json:"premium_sku_id"`
	MaxLevel        int    `json:"max_level"`
	ExpPerLevel     int    `json:"exp_per_level"`
	NeverExpires    bool   `json:"never_expires"`
	PreviewArtPath  string `json:"preview_art_path"`
}

type CloudSaveSlot struct {
	SlotKey     string `json:"slot_key"`
	PayloadJSON string `json:"payload_json"`
	ChecksumHex string `json:"checksum_hex"`
	UpdatedAt   int64  `json:"updated_at"`
}

type PveTemplate struct {
	Code            string  `json:"code"` // 6-char share code
	CreatorID       string  `json:"creator_id"`
	Name            string  `json:"name"`
	Personality     string  `json:"personality"`
	EnemyHPScale    float64 `json:"enemy_hp_scale"`
	EnemySpeedScale float64 `json:"enemy_speed_scale"`
	SpawnRateScale  float64 `json:"spawn_rate_scale"`
	FeintFrequency  float64 `json:"feint_frequency"`
	EnableLLM       bool    `json:"enable_llm"`
	EnableEasterEgg bool    `json:"enable_easter_egg"`
	RewardCapRatio  float64 `json:"reward_cap_ratio"`
	CreatedAt       int64   `json:"created_at"`
}

type Account struct {
	AccountID           string                   `json:"account_id"`
	Nickname            string                   `json:"nickname"`
	Platform            string                   `json:"platform"`
	Coins               int                      `json:"coins"`
	OwnedSKUs           []string                 `json:"owned_skus"`
	EquippedHeroID      string                   `json:"equipped_hero_id"`
	EquippedSkinID      string                   `json:"equipped_skin_id"`
	EquippedPetID       string                   `json:"equipped_pet_id"`
	TrialSkinID         string                   `json:"trial_skin_id"`
	TrialPetID          string                   `json:"trial_pet_id"`
	AdFreePermanent     bool                     `json:"ad_free_permanent"`
	JournalExp          int                      `json:"journal_exp"`
	ActiveJournalVolume string                   `json:"active_journal_volume"`
	JournalClaimedLvls  []int                    `json:"journal_claimed_lvls"`
	JournalClaimedKeys  []string                 `json:"journal_claimed_keys"`
	WeeklyAdWeek        string                   `json:"weekly_ad_week"`
	WeeklyAdCount       int                      `json:"weekly_ad_count"`
	WeeklyCelebWeek     string                   `json:"weekly_celeb_week"`
	WeeklyCelebCount    int                      `json:"weekly_celeb_count"`
	CloudSaves          map[string]CloudSaveSlot `json:"cloud_saves,omitempty"`
}

type AuditEvent struct {
	At        int64  `json:"at"`
	Action    string `json:"action"`
	AccountID string `json:"account_id"`
	Detail    string `json:"detail"`
}

type PersistedState struct {
	Accounts             map[string]*Account     `json:"accounts"`
	Templates            map[string]*PveTemplate `json:"templates"`
	Gifts                map[string]*GiftOrder   `json:"gifts"`
	Quotes               map[string]*BundleQuote `json:"quotes"`
	Orders               map[string]*PayOrder    `json:"orders"`
	OrderByIdempotency   map[string]string       `json:"order_by_idempotency"`
	ProcessedSettlements map[string]int64        `json:"processed_settlements"`
	AuditLog             []AuditEvent            `json:"audit_log"`
}

type walEntry struct {
	At    int64          `json:"at"`
	State PersistedState `json:"state"`
}

// Store manages ethical monetization, never-expiring journal, trials, gifts, payments, cloud saves, and 6-char PVE templates.
// Uses atomic snapshot + append-only WAL journal for zero-dependency crash safety; SQL DDL for PostgreSQL/MySQL/SQLite WAL lives in deploy/sql/schema.sql.
type Store struct {
	mu           sync.Mutex
	filePath     string
	walPath      string
	ticketSecret string
	skus         []SKU
	skuMap       map[string]SKU
	bundles      []BundleDef
	bundleMap    map[string]BundleDef
	journals     []JournalVolumeDef
	journalMap   map[string]JournalVolumeDef
	state        PersistedState
	walWrites    int
}

func DefaultSKUs() []SKU {
	return []SKU{
		// Free default auspicious pet granted to every player
		{ID: "pet_fortune_toad_free", Name: "招财三足小金蟾（免费伴行）", Category: "pet", Tier: "icebreaker", PriceCents: 0, CombatBonus: 0, TrialEligible: false, PreviewArtPath: "/art/pets/pet_fortune_toad_free.png"},
		// Icebreaker tier (¥1~¥12)
		{ID: "vfx_spring_firecracker", Name: "新春招财小爆竹氛围烟火", Category: "vfx", Tier: "icebreaker", PriceCents: 600, CombatBonus: 0, TrialEligible: true, PreviewArtPath: "/art/props/prop_firecracker_barrel.png"},
		{ID: "drop_gold_ingot_coins", Name: "金元宝铜钱局内掉落皮肤", Category: "drop_skin", Tier: "icebreaker", PriceCents: 600, CombatBonus: 0, TrialEligible: true, PreviewArtPath: "/art/shop/drop_gold_ingot_coins.png"},
		{ID: "vfx_calligraphy_crit", Name: "朱砂书法暴击跳字皮肤", Category: "vfx", Tier: "icebreaker", PriceCents: 600, CombatBonus: 0, TrialEligible: true, PreviewArtPath: "/art/shop/vfx_calligraphy_crit.png"},
		{ID: "card_spring_gold_bg", Name: "金玉满堂战绩卡高阶底纹", Category: "card_bg", Tier: "icebreaker", PriceCents: 800, CombatBonus: 0, TrialEligible: false, PreviewArtPath: "/art/shop/card_spring_gold_bg.png"},
		{ID: "box_spring_choice_4", Name: "新春四选一自选霓裳匣（明码非抽卡）", Category: "choice_box", Tier: "icebreaker", PriceCents: 1200, CombatBonus: 0, TrialEligible: false, PreviewArtPath: "/art/shop/bundle_spring_wealth_set.png"},
		{ID: "pass_ad_free_forever", Name: "永久免广告特权卡", Category: "ad_free", Tier: "icebreaker", PriceCents: 1200, CombatBonus: 0, TrialEligible: false, PreviewArtPath: "/art/shop/pass_ad_free_forever.png"},
		// Repeat & Bundle tier (¥18~¥68)
		{ID: "skin_daoist_spring_robe", Name: "灵铳道长·新春锦衣", Category: "skin", Tier: "bundle_item", PriceCents: 2800, CombatBonus: 0, TrialEligible: true, PreviewArtPath: "/art/characters/skin_daoist_spring_robe.png"},
		{ID: "vfx_bagua_lantern_gun", Name: "红灯笼八卦灵铳特效", Category: "vfx", Tier: "bundle_item", PriceCents: 2200, CombatBonus: 0, TrialEligible: true, PreviewArtPath: "/art/vfx/firecracker_barrage_sprites.png"},
		{ID: "pet_auspicious_pixiu", Name: "招财纳福小貔貅（0数值灵宠）", Category: "pet", Tier: "bundle_item", PriceCents: 3000, CombatBonus: 0, TrialEligible: true, PreviewArtPath: "/art/pets/pet_auspicious_pixiu.png"},
		{ID: "theme_red_lantern_hall", Name: "新春红灯笼地宫开黑主题（全队共享）", Category: "theme", Tier: "bundle_item", PriceCents: 1800, CombatBonus: 0, TrialEligible: false, HostShared: true, PreviewArtPath: "/art/ui/dungeon_red_lantern_corridor_bg.png"},
		{ID: "journal_spring_vol1", Name: "永不过期·游历手记第一卷典藏轨", Category: "journal", Tier: "bundle_item", PriceCents: 3000, CombatBonus: 0, TrialEligible: false, PreviewArtPath: "/art/shop/bundle_spring_wealth_set.png"},
		{ID: "journal_wealth_vol2", Name: "永不过期·游历手记第二卷典藏轨", Category: "journal", Tier: "bundle_item", PriceCents: 3000, CombatBonus: 0, TrialEligible: false, PreviewArtPath: "/art/shop/bundle_spring_wealth_set.png"},
		// PC / Console Buy-to-Play Host-Shared DLC & Founder Pack
		{ID: "dlc_palace_of_wealth", Name: "秘境DLC·财神宝库（房主买断4人共享）", Category: "dlc", Tier: "b2p_dlc", PriceCents: 3600, CombatBonus: 0, TrialEligible: false, HostShared: true, PreviewArtPath: "/art/characters/boss_nian_wealth_automaton.png"},
		{ID: "dlc_founder_edition", Name: "创始支持者典藏包（全队共享外观氛围）", Category: "dlc", Tier: "b2p_dlc", PriceCents: 5800, CombatBonus: 0, TrialEligible: false, HostShared: true, PreviewArtPath: "/art/shop/bundle_spring_wealth_set.png"},
	}
}

func DefaultBundles() []BundleDef {
	return []BundleDef{
		{
			ID:              "bundle_spring_wealth_set",
			Name:            "新春招财灵铳全家福礼盒（缺口8.5折）",
			ItemSKUIDs:      []string{"skin_daoist_spring_robe", "vfx_bagua_lantern_gun", "pet_auspicious_pixiu", "theme_red_lantern_hall"},
			DiscountPercent: 15,
			PreviewArtPath:  "/art/shop/bundle_spring_wealth_set.png",
		},
	}
}

func DefaultJournalVolumes() []JournalVolumeDef {
	return []JournalVolumeDef{
		{
			ID:             "vol1_lantern_corridor",
			Title:          "第一卷 · 红灯长廊游历记（永不过期）",
			PremiumSKUID:   "journal_spring_vol1",
			MaxLevel:       20,
			ExpPerLevel:    50,
			NeverExpires:   true,
			PreviewArtPath: "/art/ui/dungeon_red_lantern_corridor_bg.png",
		},
		{
			ID:             "vol2_wealth_treasury",
			Title:          "第二卷 · 招财秘境游历记（永不过期）",
			PremiumSKUID:   "journal_wealth_vol2",
			MaxLevel:       20,
			ExpPerLevel:    50,
			NeverExpires:   true,
			PreviewArtPath: "/art/shop/bundle_spring_wealth_set.png",
		},
	}
}

func NewStore(filePath, ticketSecret string) (*Store, error) {
	skus := DefaultSKUs()
	skuMap := make(map[string]SKU, len(skus))
	for _, s := range skus {
		if s.CombatBonus != 0 {
			return nil, fmt.Errorf("ethical monetization violation: sku %s has non-zero combat_bonus %d", s.ID, s.CombatBonus)
		}
		skuMap[s.ID] = s
	}
	bundles := DefaultBundles()
	bundleMap := make(map[string]BundleDef, len(bundles))
	for _, b := range bundles {
		bundleMap[b.ID] = b
	}
	journals := DefaultJournalVolumes()
	journalMap := make(map[string]JournalVolumeDef, len(journals))
	for _, j := range journals {
		journalMap[j.ID] = j
	}
	walPath := ""
	if filePath != "" {
		walPath = filePath + ".wal.jsonl"
	}
	st := &Store{
		filePath:     filePath,
		walPath:      walPath,
		ticketSecret: ticketSecret,
		skus:         skus,
		skuMap:       skuMap,
		bundles:      bundles,
		bundleMap:    bundleMap,
		journals:     journals,
		journalMap:   journalMap,
		state: PersistedState{
			Accounts:             make(map[string]*Account),
			Templates:            make(map[string]*PveTemplate),
			Gifts:                make(map[string]*GiftOrder),
			Quotes:               make(map[string]*BundleQuote),
			Orders:               make(map[string]*PayOrder),
			OrderByIdempotency:   make(map[string]string),
			ProcessedSettlements: make(map[string]int64),
		},
	}
	st.seedDefaultsLocked()
	if filePath != "" {
		if raw, err := os.ReadFile(filePath); err == nil && len(raw) > 0 {
			_ = json.Unmarshal(raw, &st.state)
		}
		st.replayWALLocked()
		st.ensureMapsLocked()
		st.seedDefaultsLocked()
	}
	return st, nil
}

func (s *Store) ensureMapsLocked() {
	if s.state.Accounts == nil {
		s.state.Accounts = make(map[string]*Account)
	}
	if s.state.Templates == nil {
		s.state.Templates = make(map[string]*PveTemplate)
	}
	if s.state.Gifts == nil {
		s.state.Gifts = make(map[string]*GiftOrder)
	}
	if s.state.Quotes == nil {
		s.state.Quotes = make(map[string]*BundleQuote)
	}
	if s.state.Orders == nil {
		s.state.Orders = make(map[string]*PayOrder)
	}
	if s.state.OrderByIdempotency == nil {
		s.state.OrderByIdempotency = make(map[string]string)
	}
	if s.state.ProcessedSettlements == nil {
		s.state.ProcessedSettlements = make(map[string]int64)
	}
}

func (s *Store) seedDefaultsLocked() {
	if _, ok := s.state.Templates["STD001"]; !ok {
		s.state.Templates["STD001"] = &PveTemplate{
			Code:            "STD001",
			CreatorID:       "system",
			Name:            "新春镇宫标准试炼",
			Personality:     "balanced",
			EnemyHPScale:    1.0,
			EnemySpeedScale: 1.0,
			SpawnRateScale:  1.0,
			FeintFrequency:  0.35,
			EnableLLM:       true,
			EnableEasterEgg: true,
			RewardCapRatio:  1.0,
		}
	}
}

func (s *Store) replayWALLocked() {
	if s.walPath == "" {
		return
	}
	f, err := os.Open(s.walPath)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var last walEntry
	var ok bool
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var entry walEntry
		if err := json.Unmarshal([]byte(line), &entry); err == nil {
			last = entry
			ok = true
		}
	}
	if ok {
		s.state = last.State
	}
}

func (s *Store) saveLocked() {
	if s.filePath == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(s.filePath), 0755)
	// Append crash-safe WAL line first
	if s.walPath != "" {
		if entryBytes, err := json.Marshal(walEntry{At: time.Now().UnixNano(), State: s.state}); err == nil {
			if wf, err := os.OpenFile(s.walPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
				_, _ = wf.Write(append(entryBytes, '\n'))
				_ = wf.Close()
				s.walWrites++
			}
		}
	}
	// Atomic snapshot checkpoint + WAL truncation when compacting
	raw, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return
	}
	tmp := s.filePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0644); err == nil {
		if err := os.Rename(tmp, s.filePath); err == nil && s.walWrites >= 16 && s.walPath != "" {
			_ = os.WriteFile(s.walPath, nil, 0644)
			s.walWrites = 0
		}
	}
}

func (s *Store) auditLocked(action, accountID, detail string) {
	s.state.AuditLog = append(s.state.AuditLog, AuditEvent{
		At:        time.Now().Unix(),
		Action:    action,
		AccountID: accountID,
		Detail:    detail,
	})
	if len(s.state.AuditLog) > 500 {
		s.state.AuditLog = s.state.AuditLog[len(s.state.AuditLog)-500:]
	}
}

func (s *Store) RecentAuditEvents(limit int) []AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 || limit > len(s.state.AuditLog) {
		limit = len(s.state.AuditLog)
	}
	start := len(s.state.AuditLog) - limit
	out := make([]AuditEvent, limit)
	copy(out, s.state.AuditLog[start:])
	return out
}

func (s *Store) LoginOrCreate(accountID, nickname, platform string) *Account {
	s.mu.Lock()
	defer s.mu.Unlock()
	if accountID == "" {
		accountID = "acc_" + randomCode(8)
	}
	if acc, ok := s.state.Accounts[accountID]; ok {
		if nickname != "" {
			acc.Nickname = nickname
		}
		if platform != "" {
			acc.Platform = platform
		}
		if acc.ActiveJournalVolume == "" {
			acc.ActiveJournalVolume = "vol1_lantern_corridor"
		}
		s.saveLocked()
		return cloneAccount(acc)
	}
	if nickname == "" {
		nickname = "灵铳道友"
	}
	if platform == "" {
		platform = "pc"
	}
	acc := &Account{
		AccountID:           accountID,
		Nickname:            nickname,
		Platform:            platform,
		OwnedSKUs:           []string{"pet_fortune_toad_free"},
		EquippedHeroID:      "daoist_gunner",
		EquippedSkinID:      "dao_spring_default",
		EquippedPetID:       "pet_fortune_toad_free",
		ActiveJournalVolume: "vol1_lantern_corridor",
		CloudSaves:          make(map[string]CloudSaveSlot),
	}
	s.state.Accounts[accountID] = acc
	s.auditLocked("login_create", accountID, platform)
	s.saveLocked()
	return cloneAccount(acc)
}

func (s *Store) GetAccount(accountID string) (*Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.state.Accounts[accountID]
	if !ok {
		return nil, false
	}
	return cloneAccount(acc), true
}

func cloneAccount(acc *Account) *Account {
	cp := *acc
	cp.OwnedSKUs = append([]string(nil), acc.OwnedSKUs...)
	cp.JournalClaimedLvls = append([]int(nil), acc.JournalClaimedLvls...)
	cp.JournalClaimedKeys = append([]string(nil), acc.JournalClaimedKeys...)
	if acc.CloudSaves != nil {
		cp.CloudSaves = make(map[string]CloudSaveSlot, len(acc.CloudSaves))
		for k, v := range acc.CloudSaves {
			cp.CloudSaves[k] = v
		}
	}
	return &cp
}

// CatalogForPlatform returns platform-compliant SKUs; domestic no-ISBN mini-games physically hide real-money IAP.
func (s *Store) CatalogForPlatform(platform string) ([]SKU, []BundleDef, bool) {
	hideIAP := strings.EqualFold(platform, "minigame_cn")
	outSKUs := make([]SKU, 0, len(s.skus))
	for _, sku := range s.skus {
		if sku.CombatBonus != 0 {
			continue // Defense-in-depth zero-stat guard
		}
		if hideIAP && sku.PriceCents > 0 {
			continue
		}
		outSKUs = append(outSKUs, sku)
	}
	outBundles := s.bundles
	if hideIAP {
		outBundles = []BundleDef{}
	}
	return outSKUs, outBundles, hideIAP
}

// StartOneMatchTrial activates a 1-match free cosmetic/pet trial, reclaimed automatically at settlement.
func (s *Store) StartOneMatchTrial(accountID, skuID string) (*Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.state.Accounts[accountID]
	if !ok {
		return nil, errors.New("account_not_found")
	}
	sku, ok := s.skuMap[skuID]
	if !ok {
		return nil, errors.New("sku_not_found")
	}
	if sku.CombatBonus != 0 {
		return nil, errors.New("combat_bonus_forbidden")
	}
	if !sku.TrialEligible {
		return nil, errors.New("sku_not_trial_eligible")
	}
	if sku.Category == "pet" {
		acc.TrialPetID = sku.ID
	} else {
		acc.TrialSkinID = sku.ID
	}
	s.auditLocked("trial_start", accountID, sku.ID)
	s.saveLocked()
	return cloneAccount(acc), nil
}

// QuoteBundle computes a Steam-style 8.5折 (15% off) missing-items-only quote with an ownership digest.
func (s *Store) QuoteBundle(accountID, bundleID string) (*BundleQuote, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.state.Accounts[accountID]
	if !ok {
		return nil, errors.New("account_not_found")
	}
	if strings.EqualFold(acc.Platform, "minigame_cn") {
		return nil, errors.New("iap_disabled_on_minigame_cn")
	}
	b, ok := s.bundleMap[bundleID]
	if !ok {
		return nil, errors.New("bundle_not_found")
	}
	missing := make([]string, 0, len(b.ItemSKUIDs))
	origCents := 0
	for _, id := range b.ItemSKUIDs {
		sku := s.skuMap[id]
		if sku.CombatBonus != 0 {
			return nil, errors.New("combat_bonus_forbidden")
		}
		if hasString(acc.OwnedSKUs, id) {
			continue
		}
		missing = append(missing, id)
		origCents += sku.PriceCents
	}
	if len(missing) == 0 {
		return nil, errors.New("bundle_already_completed")
	}
	finalCents := int(math.Round(float64(origCents) * float64(100-b.DiscountPercent) / 100.0))
	quote := &BundleQuote{
		QuoteID:         "qt_" + randomCode(10),
		AccountID:       accountID,
		BundleID:        bundleID,
		MissingSKUIDs:   missing,
		OwnedCount:      len(b.ItemSKUIDs) - len(missing),
		OriginalCents:   origCents,
		FinalPriceCents: finalCents,
		OwnershipDigest: ownershipDigest(acc.OwnedSKUs),
		ExpiresAt:       time.Now().Add(5 * time.Minute).Unix(),
	}
	s.state.Quotes[quote.QuoteID] = quote
	s.saveLocked()
	return quote, nil
}

// BuyQuotedBundle validates quote freshness & ownership digest so concurrent changes cannot cause mis-purchase.
func (s *Store) BuyQuotedBundle(accountID, quoteID string, expectedPriceCents int) (*Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.state.Accounts[accountID]
	if !ok {
		return nil, errors.New("account_not_found")
	}
	if strings.EqualFold(acc.Platform, "minigame_cn") {
		return nil, errors.New("iap_disabled_on_minigame_cn")
	}
	q, ok := s.state.Quotes[quoteID]
	if !ok || q.AccountID != accountID {
		return nil, errors.New("quote_not_found")
	}
	if q.ExpiresAt < time.Now().Unix() {
		return nil, errors.New("quote_expired")
	}
	if q.FinalPriceCents != expectedPriceCents {
		return nil, errors.New("quote_price_mismatch")
	}
	if q.OwnershipDigest != ownershipDigest(acc.OwnedSKUs) {
		return nil, errors.New("ownership_changed_requote_required")
	}
	for _, id := range q.MissingSKUIDs {
		if s.skuMap[id].CombatBonus != 0 {
			return nil, errors.New("combat_bonus_forbidden")
		}
		if !hasString(acc.OwnedSKUs, id) {
			acc.OwnedSKUs = append(acc.OwnedSKUs, id)
		}
	}
	delete(s.state.Quotes, quoteID)
	s.auditLocked("bundle_buy", accountID, fmt.Sprintf("%s:%d", q.BundleID, q.FinalPriceCents))
	s.saveLocked()
	return cloneAccount(acc), nil
}

// BuySKU buys a single pure-cosmetic SKU (or permanent ad-free card) after verifying combat_bonus == 0.
func (s *Store) BuySKU(accountID, skuID string) (*Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.state.Accounts[accountID]
	if !ok {
		return nil, errors.New("account_not_found")
	}
	sku, ok := s.skuMap[skuID]
	if !ok {
		return nil, errors.New("sku_not_found")
	}
	if sku.CombatBonus != 0 {
		return nil, errors.New("combat_bonus_forbidden")
	}
	if strings.EqualFold(acc.Platform, "minigame_cn") && sku.PriceCents > 0 {
		return nil, errors.New("iap_disabled_on_minigame_cn")
	}
	s.grantSKULocked(acc, sku)
	s.auditLocked("sku_buy", accountID, sku.ID)
	s.saveLocked()
	return cloneAccount(acc), nil
}

func (s *Store) grantSKULocked(acc *Account, sku SKU) {
	if !hasString(acc.OwnedSKUs, sku.ID) {
		acc.OwnedSKUs = append(acc.OwnedSKUs, sku.ID)
	}
	if sku.Category == "ad_free" {
		acc.AdFreePermanent = true
	}
}

// CreatePayOrder creates an idempotent pending store order for real channel payment + async webhook verification.
func (s *Store) CreatePayOrder(accountID, skuID, channel, idempotencyKey string) (*PayOrder, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.state.Accounts[accountID]
	if !ok {
		return nil, false, errors.New("account_not_found")
	}
	sku, ok := s.skuMap[skuID]
	if !ok {
		return nil, false, errors.New("sku_not_found")
	}
	if sku.CombatBonus != 0 {
		return nil, false, errors.New("combat_bonus_forbidden")
	}
	if strings.EqualFold(acc.Platform, "minigame_cn") && sku.PriceCents > 0 {
		return nil, false, errors.New("iap_disabled_on_minigame_cn")
	}
	if idempotencyKey != "" {
		if existingID, exists := s.state.OrderByIdempotency[accountID+":"+idempotencyKey]; exists {
			if ord, ok := s.state.Orders[existingID]; ok {
				cp := *ord
				return &cp, true, nil
			}
		}
	}
	now := time.Now().Unix()
	ord := &PayOrder{
		OrderID:        "ord_" + randomCode(12),
		IdempotencyKey: idempotencyKey,
		AccountID:      accountID,
		SKUID:          sku.ID,
		Channel:        channel,
		AmountCents:    sku.PriceCents,
		Status:         "pending",
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	s.state.Orders[ord.OrderID] = ord
	if idempotencyKey != "" {
		s.state.OrderByIdempotency[accountID+":"+idempotencyKey] = ord.OrderID
	}
	s.auditLocked("pay_order_create", accountID, fmt.Sprintf("order=%s sku=%s channel=%s", ord.OrderID, sku.ID, channel))
	s.saveLocked()
	cp := *ord
	return &cp, false, nil
}

// ProcessPayWebhook handles idempotent "paid" (with redelivery) and "refund"/"chargeback" rollback events.
func (s *Store) ProcessPayWebhook(orderID, eventType, channelTxID string) (*PayOrder, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ord, ok := s.state.Orders[orderID]
	if !ok {
		return nil, false, errors.New("order_not_found")
	}
	acc, ok := s.state.Accounts[ord.AccountID]
	if !ok {
		return nil, false, errors.New("account_not_found")
	}
	sku, ok := s.skuMap[ord.SKUID]
	if !ok || sku.CombatBonus != 0 {
		return nil, false, errors.New("invalid_sku")
	}
	now := time.Now().Unix()
	switch strings.ToLower(strings.TrimSpace(eventType)) {
	case "paid", "redeliver":
		if ord.Status == "paid" {
			cp := *ord
			return &cp, true, nil // Idempotent anti-replay: already granted
		}
		if ord.Status == "refunded" {
			return nil, false, errors.New("order_already_refunded")
		}
		s.grantSKULocked(acc, sku)
		ord.Status = "paid"
		ord.ChannelTxID = channelTxID
		ord.UpdatedAt = now
		s.auditLocked("pay_webhook_paid", ord.AccountID, fmt.Sprintf("order=%s sku=%s tx=%s", ord.OrderID, ord.SKUID, channelTxID))
		s.saveLocked()
		cp := *ord
		return &cp, false, nil
	case "refund", "chargeback":
		if ord.Status == "refunded" {
			cp := *ord
			return &cp, true, nil
		}
		acc.OwnedSKUs = removeString(acc.OwnedSKUs, ord.SKUID)
		if acc.EquippedSkinID == ord.SKUID {
			acc.EquippedSkinID = "dao_spring_default"
		}
		if acc.EquippedPetID == ord.SKUID {
			acc.EquippedPetID = "pet_fortune_toad_free"
		}
		if sku.Category == "ad_free" {
			acc.AdFreePermanent = false
		}
		ord.Status = "refunded"
		ord.UpdatedAt = now
		s.auditLocked("pay_webhook_refund", ord.AccountID, fmt.Sprintf("order=%s sku=%s", ord.OrderID, ord.SKUID))
		s.saveLocked()
		cp := *ord
		return &cp, false, nil
	default:
		return nil, false, fmt.Errorf("unsupported_webhook_event:%s", eventType)
	}
}

// ClaimRewardedAd grants voluntary cosmetic reward with weekly cap; permanent ad-free card skips ad viewing cleanly.
func (s *Store) ClaimRewardedAd(accountID, placement string, adRewardEnabled bool) (int, int, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.state.Accounts[accountID]
	if !ok {
		return 0, 0, false, errors.New("account_not_found")
	}
	if !strings.HasPrefix(strings.ToLower(acc.Platform), "minigame") && !strings.EqualFold(acc.Platform, "webgl") {
		return 0, 0, false, errors.New("ads_disabled_on_platform")
	}
	if !adRewardEnabled && !acc.AdFreePermanent {
		return 0, 0, false, errors.New("voluntary_ads_disabled")
	}
	wk := isoWeekKey(time.Now())
	if acc.WeeklyAdWeek != wk {
		acc.WeeklyAdWeek = wk
		acc.WeeklyAdCount = 0
	}
	if acc.WeeklyAdCount >= MaxWeeklyAdRewards {
		return 0, 0, acc.AdFreePermanent, errors.New("weekly_ad_cap_reached")
	}
	acc.WeeklyAdCount++
	acc.Coins += 35 // Cosmetic / in-lobby lantern charm coins only (0 combat bonus)
	remaining := MaxWeeklyAdRewards - acc.WeeklyAdCount
	s.auditLocked("voluntary_ad_reward", accountID, fmt.Sprintf("placement=%s skipped_by_card=%v week=%s count=%d", placement, acc.AdFreePermanent, wk, acc.WeeklyAdCount))
	s.saveLocked()
	return 35, remaining, acc.AdFreePermanent, nil
}

// GetJournalState returns the never-expiring multi-volume travel journal shelf state.
func (s *Store) GetJournalState(accountID string) (string, int, int, []JournalVolumeDef, []string, []string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.state.Accounts[accountID]
	if !ok {
		return "", 0, 0, nil, nil, nil, errors.New("account_not_found")
	}
	volID := acc.ActiveJournalVolume
	if volID == "" {
		volID = "vol1_lantern_corridor"
	}
	vol := s.journalMap[volID]
	level := 1 + acc.JournalExp/maxInt(1, vol.ExpPerLevel)
	if level > vol.MaxLevel {
		level = vol.MaxLevel
	}
	unlockedPremium := make([]string, 0)
	for _, j := range s.journals {
		if hasString(acc.OwnedSKUs, j.PremiumSKUID) {
			unlockedPremium = append(unlockedPremium, j.ID)
		}
	}
	claimed := append([]string(nil), acc.JournalClaimedKeys...)
	return volID, acc.JournalExp, level, s.journals, unlockedPremium, claimed, nil
}

// SwitchJournalVolume switches active volume on the never-expiring journal shelf (zero season reset).
func (s *Store) SwitchJournalVolume(accountID, volumeID string) (*Account, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.state.Accounts[accountID]
	if !ok {
		return nil, errors.New("account_not_found")
	}
	if _, ok := s.journalMap[volumeID]; !ok {
		return nil, errors.New("journal_volume_not_found")
	}
	acc.ActiveJournalVolume = volumeID
	s.auditLocked("journal_switch", accountID, volumeID)
	s.saveLocked()
	return cloneAccount(acc), nil
}

// ClaimJournalReward claims a free or premium track level reward on any never-expiring journal volume.
func (s *Store) ClaimJournalReward(accountID, volumeID string, level int, track string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.state.Accounts[accountID]
	if !ok {
		return 0, errors.New("account_not_found")
	}
	vol, ok := s.journalMap[volumeID]
	if !ok {
		return 0, errors.New("journal_volume_not_found")
	}
	if level < 1 || level > vol.MaxLevel {
		return 0, errors.New("invalid_journal_level")
	}
	unlockedLevel := 1 + acc.JournalExp/maxInt(1, vol.ExpPerLevel)
	if level > unlockedLevel {
		return 0, errors.New("journal_level_locked")
	}
	track = strings.ToLower(strings.TrimSpace(track))
	if track != "free" && track != "premium" {
		return 0, errors.New("invalid_journal_track")
	}
	if track == "premium" && !hasString(acc.OwnedSKUs, vol.PremiumSKUID) {
		return 0, errors.New("journal_premium_not_owned")
	}
	key := fmt.Sprintf("%s:%d:%s", volumeID, level, track)
	if hasString(acc.JournalClaimedKeys, key) {
		return 0, errors.New("journal_reward_already_claimed")
	}
	acc.JournalClaimedKeys = append(acc.JournalClaimedKeys, key)
	if !hasInt(acc.JournalClaimedLvls, level) {
		acc.JournalClaimedLvls = append(acc.JournalClaimedLvls, level)
	}
	rewardCoins := 30
	if track == "premium" {
		rewardCoins = 60
	}
	acc.Coins += rewardCoins
	s.auditLocked("journal_claim", accountID, key)
	s.saveLocked()
	return rewardCoins, nil
}

// TriggerRoomCelebration fires a 0-combat-bonus team-shared festive prop with a strict weekly cap (anti-camping).
func (s *Store) TriggerRoomCelebration(accountID, roomID, propID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.state.Accounts[accountID]
	if !ok {
		return 0, errors.New("account_not_found")
	}
	switch propID {
	case "prop_spring_firecrackers", "prop_auspicious_lanterns", "prop_team_costume_blessing":
	default:
		return 0, errors.New("invalid_celebration_prop")
	}
	wk := isoWeekKey(time.Now())
	if acc.WeeklyCelebWeek != wk {
		acc.WeeklyCelebWeek = wk
		acc.WeeklyCelebCount = 0
	}
	if acc.WeeklyCelebCount >= MaxWeeklyCelebrations {
		return 0, errors.New("weekly_celebration_cap_reached")
	}
	acc.WeeklyCelebCount++
	rem := MaxWeeklyCelebrations - acc.WeeklyCelebCount
	s.auditLocked("room_celebration", accountID, fmt.Sprintf("room=%s prop=%s combat_bonus=0 rem=%d", roomID, propID, rem))
	s.saveLocked()
	return rem, nil
}

// SaveCloudRun persists a tamper-checked mid-run solo suspend snapshot (size-bounded & HMAC checksummed).
func (s *Store) SaveCloudRun(accountID, slotKey, payloadJSON string) (*CloudSaveSlot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.state.Accounts[accountID]
	if !ok {
		return nil, errors.New("account_not_found")
	}
	slotKey = strings.TrimSpace(slotKey)
	if slotKey == "" || len(slotKey) > 32 || strings.ContainsAny(slotKey, `/\..`) {
		return nil, errors.New("invalid_slot_key")
	}
	if len(payloadJSON) == 0 || len(payloadJSON) > MaxCloudSaveBytes {
		return nil, errors.New("cloud_save_size_out_of_bounds")
	}
	if !json.Valid([]byte(payloadJSON)) {
		return nil, errors.New("cloud_save_invalid_json")
	}
	if acc.CloudSaves == nil {
		acc.CloudSaves = make(map[string]CloudSaveSlot)
	}
	slot := CloudSaveSlot{
		SlotKey:     slotKey,
		PayloadJSON: payloadJSON,
		ChecksumHex: SignHMACSignature(s.ticketSecret, []byte(accountID+"|"+slotKey+"|"+payloadJSON)),
		UpdatedAt:   time.Now().Unix(),
	}
	acc.CloudSaves[slotKey] = slot
	s.auditLocked("cloud_save", accountID, fmt.Sprintf("slot=%s bytes=%d", slotKey, len(payloadJSON)))
	s.saveLocked()
	return &slot, nil
}

// LoadCloudRun validates the HMAC checksum before returning a saved solo run snapshot.
func (s *Store) LoadCloudRun(accountID, slotKey string) (*CloudSaveSlot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.state.Accounts[accountID]
	if !ok {
		return nil, errors.New("account_not_found")
	}
	slot, ok := acc.CloudSaves[slotKey]
	if !ok {
		return nil, errors.New("cloud_save_not_found")
	}
	if !VerifyHMACSignature(s.ticketSecret, []byte(accountID+"|"+slotKey+"|"+slot.PayloadJSON), slot.ChecksumHex) {
		return nil, errors.New("cloud_save_tampered")
	}
	cp := slot
	return &cp, nil
}

// GiftCosmetics sends pure-cosmetic SKUs to a friend and tracks an exact revocation bitmap for chargebacks.
func (s *Store) GiftCosmetics(senderID, recipientID string, skuIDs []string) (*GiftOrder, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sender, ok := s.state.Accounts[senderID]
	if !ok {
		return nil, errors.New("sender_not_found")
	}
	recipient, ok := s.state.Accounts[recipientID]
	if !ok {
		return nil, errors.New("recipient_not_found")
	}
	if strings.EqualFold(sender.Platform, "minigame_cn") || strings.EqualFold(recipient.Platform, "minigame_cn") {
		return nil, errors.New("gifting_disabled_on_minigame_cn")
	}
	if len(skuIDs) == 0 || len(skuIDs) > 64 {
		return nil, errors.New("invalid_gift_sku_count")
	}
	var bitmap uint64
	granted := make([]string, 0, len(skuIDs))
	for i, id := range skuIDs {
		sku, ok := s.skuMap[id]
		if !ok {
			return nil, fmt.Errorf("unknown sku %s", id)
		}
		if sku.CombatBonus != 0 {
			return nil, errors.New("combat_bonus_forbidden")
		}
		if !hasString(recipient.OwnedSKUs, id) {
			recipient.OwnedSKUs = append(recipient.OwnedSKUs, id)
			bitmap |= (1 << uint(i))
		}
		granted = append(granted, id)
	}
	order := &GiftOrder{
		OrderID:          "gift_" + randomCode(10),
		SenderID:         senderID,
		RecipientID:      recipientID,
		SKUIDs:           granted,
		RevocationBitmap: bitmap,
		CreatedAt:        time.Now().Unix(),
	}
	s.state.Gifts[order.OrderID] = order
	s.auditLocked("gift_send", senderID, fmt.Sprintf("to=%s order=%s bitmap=%b", recipientID, order.OrderID, bitmap))
	s.saveLocked()
	return order, nil
}

// ProcessChargeback surgically reclaims ONLY the exact gifted SKUs marked in RevocationBitmap.
func (s *Store) ProcessChargeback(orderID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	order, ok := s.state.Gifts[orderID]
	if !ok {
		return nil, errors.New("gift_order_not_found")
	}
	if order.Refunded {
		return []string{}, nil
	}
	recipient, ok := s.state.Accounts[order.RecipientID]
	if !ok {
		return nil, errors.New("recipient_not_found")
	}
	reclaimed := make([]string, 0)
	for i, skuID := range order.SKUIDs {
		if (order.RevocationBitmap & (1 << uint(i))) == 0 {
			continue // Recipient already owned it independently; do NOT revoke!
		}
		recipient.OwnedSKUs = removeString(recipient.OwnedSKUs, skuID)
		if recipient.EquippedSkinID == skuID {
			recipient.EquippedSkinID = "dao_spring_default"
		}
		if recipient.EquippedPetID == skuID {
			recipient.EquippedPetID = "pet_fortune_toad_free"
		}
		order.RevocationBitmap &^= (1 << uint(i))
		reclaimed = append(reclaimed, skuID)
	}
	order.Refunded = true
	s.auditLocked("chargeback_revoke", order.RecipientID, fmt.Sprintf("order=%s revoked=%v", orderID, reclaimed))
	s.saveLocked()
	return reclaimed, nil
}

// CreatePveTemplate validates server-side hard bounds, calculates anti-farm reward cap, and returns a 6-char code.
func (s *Store) CreatePveTemplate(creatorID string, req PveTemplate) (*PveTemplate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if req.Name == "" {
		req.Name = "自定义灵铳秘境"
	}
	if len([]rune(req.Name)) > 24 {
		req.Name = string([]rune(req.Name)[:24])
	}
	switch req.Personality {
	case "aggressive", "tactical", "trickster", "balanced":
	default:
		req.Personality = "balanced"
	}
	req.EnemyHPScale = clampFloat(req.EnemyHPScale, 0.6, 2.5, 1.0)
	req.EnemySpeedScale = clampFloat(req.EnemySpeedScale, 0.7, 1.6, 1.0)
	req.SpawnRateScale = clampFloat(req.SpawnRateScale, 0.6, 2.0, 1.0)
	req.FeintFrequency = clampFloat(req.FeintFrequency, 0.0, 1.0, 0.35)
	diff := (req.EnemyHPScale + req.EnemySpeedScale + req.SpawnRateScale) / 3.0
	if diff < 1.0 {
		req.RewardCapRatio = math.Round(diff*100) / 100
	} else {
		req.RewardCapRatio = 1.0
	}
	code := ""
	for i := 0; i < 16; i++ {
		c := randomCode(6)
		if _, exists := s.state.Templates[c]; !exists {
			code = c
			break
		}
	}
	if code == "" {
		return nil, errors.New("failed_to_allocate_code")
	}
	req.Code = code
	req.CreatorID = creatorID
	req.CreatedAt = time.Now().Unix()
	cp := req
	s.state.Templates[code] = &cp
	s.auditLocked("pve_template_create", creatorID, code)
	s.saveLocked()
	return &cp, nil
}

func (s *Store) GetPveTemplate(code string) (*PveTemplate, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.state.Templates[strings.ToUpper(strings.TrimSpace(code))]
	if !ok {
		return nil, false
	}
	cp := *t
	return &cp, true
}

// MarkSettlementProcessed guards settlement webhooks against replay (returns true if already processed).
func (s *Store) MarkSettlementProcessed(settlementKey string) bool {
	if settlementKey == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.state.ProcessedSettlements[settlementKey]; exists {
		return true
	}
	s.state.ProcessedSettlements[settlementKey] = time.Now().Unix()
	s.saveLocked()
	return false
}

// ApplySettlement credits match rewards, advances never-expiring journal XP, and reclaims 1-match trials.
func (s *Store) ApplySettlement(accountID string, coins, kills, synergies int) (*Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.state.Accounts[accountID]
	if !ok {
		return nil, false
	}
	if coins < 0 {
		coins = 0
	}
	if kills < 0 {
		kills = 0
	}
	if synergies < 0 {
		synergies = 0
	}
	acc.Coins += coins
	acc.JournalExp += 25 + kills*3 + synergies*10
	// Automatically reclaim 1-match free trial skin/pet upon match completion
	trialReclaimed := acc.TrialSkinID != "" || acc.TrialPetID != ""
	acc.TrialSkinID = ""
	acc.TrialPetID = ""
	s.auditLocked("battle_settlement", accountID, fmt.Sprintf("coins=%d journal_exp=%d trial_reclaimed=%v", coins, acc.JournalExp, trialReclaimed))
	s.saveLocked()
	return cloneAccount(acc), trialReclaimed
}

func (s *Store) SetHero(accountID, heroID string) {
	switch heroID {
	case "daoist_gunner", "coin_ranger", "thunder_master", "jade_archer":
	default:
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if acc, ok := s.state.Accounts[accountID]; ok {
		acc.EquippedHeroID = heroID
		s.saveLocked()
	}
}

func (s *Store) SignBattleTicket(accountID, roomID, role string) (string, error) {
	s.mu.Lock()
	acc, ok := s.state.Accounts[accountID]
	s.mu.Unlock()
	if !ok {
		return "", errors.New("account_not_found")
	}
	hero := acc.EquippedHeroID
	if hero == "" {
		hero = "daoist_gunner"
	}
	skin := acc.EquippedSkinID
	if acc.TrialSkinID != "" {
		skin = acc.TrialSkinID
	}
	pet := acc.EquippedPetID
	if acc.TrialPetID != "" {
		pet = acc.TrialPetID
	}
	payload := map[string]any{
		"account_id": acc.AccountID,
		"nickname":   acc.Nickname,
		"room_id":    roomID,
		"role":       role,
		"hero_id":    hero,
		"skin_id":    skin,
		"pet_id":     pet,
		"expires_at": time.Now().Add(2 * time.Hour).Unix(),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	body := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, []byte(s.ticketSecret))
	mac.Write([]byte(body))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return body + "." + sig, nil
}

func (s *Store) VerifySettlementSignature(rawBody []byte, sigHex string) bool {
	return VerifyHMACSignature(s.ticketSecret, rawBody, sigHex)
}

func isoWeekKey(t time.Time) string {
	y, w := t.UTC().ISOWeek()
	return fmt.Sprintf("%04d-W%02d", y, w)
}

func randomCode(n int) string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b)
}

func hasString(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

func hasInt(list []int, target int) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

func removeString(list []string, target string) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		if v != target {
			out = append(out, v)
		}
	}
	return out
}

func ownershipDigest(owned []string) string {
	sum := sha256.Sum256([]byte(strings.Join(owned, ",")))
	return hex.EncodeToString(sum[:8])
}

func clampFloat(v, lo, hi, fallback float64) float64 {
	if v == 0 {
		return fallback
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return math.Round(v*100) / 100
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
