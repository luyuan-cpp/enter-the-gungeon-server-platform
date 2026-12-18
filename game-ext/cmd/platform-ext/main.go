package main

import (
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"

	gameext "enter-the-gungeon/server-platform-ext"
)

func main() {
	cfg := gameext.ServerConfig{
		Addr:                envOr("PLATFORM_HTTP_ADDR", ":8080"),
		AuthMode:            envOr("DAO_AUTH_MODE", "sandbox"),
		PayMode:             envOr("DAO_PAY_MODE", "sandbox"),
		AdRewardEnabled:     strings.EqualFold(os.Getenv("DAO_AD_REWARD_ENABLED"), "true"),
		CORSAllowedOrigins:  envOr("DAO_CORS_ALLOWED_ORIGINS", "*"),
		TicketSecret:        envOr("INTERNAL_TICKET_SECRET", "change-me-in-prod"),
		BattleServerURL:     envOr("BATTLE_SERVER_URL", "http://127.0.0.1:8090"),
		DataFilePath:        envOr("PLATFORM_DATA_PATH", "./data/platform_ext_state.json"),
		RateLimitIPRPS:      envFloat("RATE_LIMIT_IP_RPS", 30),
		RateLimitAccountRPS: envFloat("RATE_LIMIT_ACCOUNT_RPS", 15),
		ChannelCreds:        gameext.LoadChannelCredentialsFromEnv(),
	}
	srv, err := gameext.NewPlatformServer(cfg)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("[server-platform/game-ext] listening on %s (auth=%s pay=%s ad_enabled=%v ip_rps=%.0f)",
		cfg.Addr, cfg.AuthMode, cfg.PayMode, cfg.AdRewardEnabled, cfg.RateLimitIPRPS)
	if err := http.ListenAndServe(cfg.Addr, srv.Handler()); err != nil {
		log.Fatal(err)
	}
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

func envFloat(k string, fallback float64) float64 {
	if v, err := strconv.ParseFloat(os.Getenv(k), 64); err == nil && v > 0 {
		return v
	}
	return fallback
}
