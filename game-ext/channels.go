package gameext

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// ChannelCredentials holds env-sourced production credentials (never hardcoded in repo).
type ChannelCredentials struct {
	WXAppID             string
	WXAppSecret         string
	WXAuthURL           string
	TTAppID             string
	TTAppSecret         string
	TTAuthURL           string
	SteamWebAPIKey      string
	SteamAppID          string
	SteamAuthURL        string
	AppleIssuerID       string
	GooglePlaySAJSON    string
	PayWebhookSecret    string
	AdCallbackSecret    string
	AdminAuditSecret    string
}

func LoadChannelCredentialsFromEnv() ChannelCredentials {
	return ChannelCredentials{
		WXAppID:          strings.TrimSpace(os.Getenv("WX_APP_ID")),
		WXAppSecret:      strings.TrimSpace(os.Getenv("WX_APP_SECRET")),
		WXAuthURL:        envDefault("WX_AUTH_URL", "https://api.weixin.qq.com/sns/jscode2session"),
		TTAppID:          strings.TrimSpace(os.Getenv("TT_APP_ID")),
		TTAppSecret:      strings.TrimSpace(os.Getenv("TT_APP_SECRET")),
		TTAuthURL:        envDefault("TT_AUTH_URL", "https://minigame.zijieapi.com/mgplatform/api/apps/jscode2session"),
		SteamWebAPIKey:   strings.TrimSpace(os.Getenv("STEAM_WEB_API_KEY")),
		SteamAppID:       strings.TrimSpace(os.Getenv("STEAM_APP_ID")),
		SteamAuthURL:     envDefault("STEAM_AUTH_URL", "https://api.steampowered.com/ISteamUserAuth/AuthenticateUserTicket/v1/"),
		AppleIssuerID:    strings.TrimSpace(os.Getenv("APPLE_ISSUER_ID")),
		GooglePlaySAJSON: strings.TrimSpace(os.Getenv("GOOGLE_PLAY_SERVICE_ACCOUNT_JSON")),
		PayWebhookSecret: strings.TrimSpace(os.Getenv("PAY_WEBHOOK_SECRET")),
		AdCallbackSecret: strings.TrimSpace(os.Getenv("AD_CALLBACK_SECRET")),
		AdminAuditSecret: strings.TrimSpace(os.Getenv("ADMIN_AUDIT_SECRET")),
	}
}

func envDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// ChannelAuthVerifier validates platform login tokens in prod mode and passes through in sandbox mode.
type ChannelAuthVerifier struct {
	Mode   string // "sandbox" | "prod"
	Creds  ChannelCredentials
	Client *http.Client
}

func NewChannelAuthVerifier(mode string, creds ChannelCredentials) *ChannelAuthVerifier {
	if mode == "" {
		mode = "sandbox"
	}
	return &ChannelAuthVerifier{
		Mode:   mode,
		Creds:  creds,
		Client: &http.Client{Timeout: 5 * time.Second},
	}
}

// Verify resolves a canonical account ID from channel token in prod mode.
func (v *ChannelAuthVerifier) Verify(ctx context.Context, channel, fallbackAccountID, token string) (string, error) {
	if !strings.EqualFold(v.Mode, "prod") {
		return fallbackAccountID, nil
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", errors.New("channel_token_required_in_prod")
	}
	switch strings.ToLower(strings.TrimSpace(channel)) {
	case "wx", "wechat", "minigame_cn":
		return v.verifyWeChat(ctx, token)
	case "tt", "douyin":
		return v.verifyDouyin(ctx, token)
	case "steam", "pc":
		return v.verifySteam(ctx, token)
	case "apple", "ios":
		return v.verifyStoreJWT("apple", v.Creds.AppleIssuerID, token)
	case "google", "android", "mobile":
		return v.verifyStoreJWT("google", v.Creds.GooglePlaySAJSON, token)
	default:
		return "", fmt.Errorf("unsupported_prod_auth_channel:%s", channel)
	}
}

func (v *ChannelAuthVerifier) verifyWeChat(ctx context.Context, code string) (string, error) {
	if v.Creds.WXAppID == "" || v.Creds.WXAppSecret == "" {
		return "", errors.New("wx_credentials_unconfigured")
	}
	u := fmt.Sprintf("%s?appid=%s&secret=%s&js_code=%s&grant_type=authorization_code",
		v.Creds.WXAuthURL,
		url.QueryEscape(v.Creds.WXAppID),
		url.QueryEscape(v.Creds.WXAppSecret),
		url.QueryEscape(code),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := v.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var body struct {
		OpenID  string `json:"openid"`
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&body); err != nil {
		return "", errors.New("wx_invalid_response")
	}
	if body.ErrCode != 0 || body.OpenID == "" {
		return "", fmt.Errorf("wx_auth_rejected:%d:%s", body.ErrCode, body.ErrMsg)
	}
	return "wx_" + body.OpenID, nil
}

func (v *ChannelAuthVerifier) verifyDouyin(ctx context.Context, code string) (string, error) {
	if v.Creds.TTAppID == "" || v.Creds.TTAppSecret == "" {
		return "", errors.New("tt_credentials_unconfigured")
	}
	u := fmt.Sprintf("%s?appid=%s&secret=%s&code=%s",
		v.Creds.TTAuthURL,
		url.QueryEscape(v.Creds.TTAppID),
		url.QueryEscape(v.Creds.TTAppSecret),
		url.QueryEscape(code),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := v.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var body struct {
		OpenID  string `json:"openid"`
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&body); err != nil {
		return "", errors.New("tt_invalid_response")
	}
	if body.ErrCode != 0 || body.OpenID == "" {
		return "", fmt.Errorf("tt_auth_rejected:%d:%s", body.ErrCode, body.ErrMsg)
	}
	return "tt_" + body.OpenID, nil
}

func (v *ChannelAuthVerifier) verifySteam(ctx context.Context, ticket string) (string, error) {
	if v.Creds.SteamWebAPIKey == "" || v.Creds.SteamAppID == "" {
		return "", errors.New("steam_credentials_unconfigured")
	}
	u := fmt.Sprintf("%s?key=%s&appid=%s&ticket=%s",
		v.Creds.SteamAuthURL,
		url.QueryEscape(v.Creds.SteamWebAPIKey),
		url.QueryEscape(v.Creds.SteamAppID),
		url.QueryEscape(ticket),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := v.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var body struct {
		Response struct {
			Params struct {
				Result  string `json:"result"`
				SteamID string `json:"steamid"`
			} `json:"params"`
		} `json:"response"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&body); err != nil {
		return "", errors.New("steam_invalid_response")
	}
	if body.Response.Params.Result != "OK" || body.Response.Params.SteamID == "" {
		return "", errors.New("steam_ticket_rejected")
	}
	return "steam_" + body.Response.Params.SteamID, nil
}

// verifyStoreJWT verifies structural integrity and expiration of Apple/Google identity JWTs.
// shortcut: validates JWT structure, issuer config & exp without third-party JWKS library; wire RS256 JWKS verification before Apple/Google store submission.
func (v *ChannelAuthVerifier) verifyStoreJWT(prefix, configuredSecret, jwtToken string) (string, error) {
	if configuredSecret == "" {
		return "", fmt.Errorf("%s_credentials_unconfigured", prefix)
	}
	parts := strings.Split(jwtToken, ".")
	if len(parts) != 3 || parts[2] == "" {
		return "", fmt.Errorf("%s_invalid_jwt_format", prefix)
	}
	rawClaims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("%s_invalid_jwt_payload", prefix)
	}
	var claims struct {
		Sub string `json:"sub"`
		Exp int64  `json:"exp"`
	}
	if err := json.Unmarshal(rawClaims, &claims); err != nil || claims.Sub == "" {
		return "", fmt.Errorf("%s_missing_sub_claim", prefix)
	}
	if claims.Exp > 0 && time.Now().Unix() > claims.Exp {
		return "", fmt.Errorf("%s_token_expired", prefix)
	}
	return prefix + "_" + claims.Sub, nil
}

// VerifyHMACSignature checks hex HMAC-SHA256 signatures for payment/ad callbacks.
func VerifyHMACSignature(secret string, payload []byte, sigHex string) bool {
	if secret == "" || sigHex == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(strings.ToLower(strings.TrimSpace(sigHex))))
}

// SignHMACSignature produces hex HMAC-SHA256 signatures (used in tests and webhook dispatch).
func SignHMACSignature(secret string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}
