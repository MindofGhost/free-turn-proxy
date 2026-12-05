package vkauth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"

	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/google/uuid"
	"github.com/samosvalishe/free-turn-proxy/internal/provider"
	"github.com/samosvalishe/free-turn-proxy/internal/provider/vk/internal/browserprofile"
)

const (
	accountAPIBase        = "https://api.vk.ru/method/"
	accountAPIQuery       = "?v=5.285&client_id=6287487"
	accountCallsURL       = "https://calls.okcdn.ru/fb.do"
	accountApplicationKey = "CGMMEJLGDIHBABABA"
)

// Account authorization only reads parameters of the existing call, never creates one.
func (c *Client) getAccountTokenChain(ctx context.Context, httpClient tlsclient.HttpClient, profile browserprofile.Profile, link string, streamID int) (string, string, []string, error) {
	c.log.Debugf("[STREAM %d] [VK Auth] Using account token", streamID)
	preview, err := c.accountRequest(ctx, httpClient, profile, accountAPIBase+"calls.getCallPreview"+accountAPIQuery, url.Values{
		"vk_join_link": {"https://vk.ru/call/join/" + link},
		"access_token": {c.token},
	})
	if err != nil {
		return "", "", nil, fmt.Errorf("getCallPreview: %w", err)
	}
	previewResponse, _ := preview["response"].(map[string]any)
	callID, _ := previewResponse["call_id"].(string)
	if callID == "" {
		return "", "", nil, fmt.Errorf("getCallPreview: missing call_id")
	}
	callToken, err := c.accountRequest(ctx, httpClient, profile, accountAPIBase+"messages.getCallToken"+accountAPIQuery, url.Values{
		"access_token": {c.token},
		"env":          {"production"},
	})
	if err != nil {
		return "", "", nil, fmt.Errorf("getCallToken: %w", err)
	}
	tokenResponse, _ := callToken["response"].(map[string]any)
	authToken, _ := tokenResponse["token"].(string)
	if authToken == "" {
		return "", "", nil, fmt.Errorf("getCallToken: missing token")
	}
	deviceID := uuid.NewString()
	sessionData, err := json.Marshal(struct {
		AuthToken     string `json:"auth_token"`
		Version       int    `json:"version"`
		DeviceID      string `json:"device_id"`
		ClientVersion string `json:"client_version"`
	}{authToken, 3, deviceID, "1.0.1"})
	if err != nil {
		return "", "", nil, fmt.Errorf("encode account session: %w", err)
	}
	session, err := c.accountRequest(ctx, httpClient, profile, accountCallsURL, url.Values{
		"method":                   {"auth.anonymLogin"},
		"application_key":          {accountApplicationKey},
		"format":                   {"JSON"},
		"session_data":             {string(sessionData)},
		"device_id":                {deviceID},
		"verification_supported":   {"true"},
		"verification_supported_v": {"1"},
		"client":                   {"test"},
		"gen_token":                {"true"},
	})
	if err != nil {
		return "", "", nil, fmt.Errorf("account login: %w", err)
	}
	sessionKey, _ := session["session_key"].(string)
	if sessionKey == "" {
		return "", "", nil, fmt.Errorf("account login: missing session_key")
	}
	params, err := c.accountRequest(ctx, httpClient, profile, accountCallsURL, url.Values{
		"method":          {"vchat.getConversationParams"},
		"application_key": {accountApplicationKey},
		"format":          {"JSON"},
		"session_key":     {sessionKey},
		"conversationId":  {callID},
	})
	if err != nil {
		return "", "", nil, fmt.Errorf("getConversationParams: %w", err)
	}
	return c.parseTurnCreds(params, streamID)
}

func (c *Client) accountRequest(ctx context.Context, httpClient tlsclient.HttpClient, profile browserprofile.Profile, endpoint string, data url.Values) (map[string]any, error) {
	resp, err := c.doRequest(ctx, httpClient, profile, data.Encode(), endpoint)
	if err != nil {
		return nil, err
	}
	var code float64
	if apiError, exists := resp["error"]; exists {
		fields, _ := apiError.(map[string]any)
		code, _ = fields["error_code"].(float64)
	} else if value, exists := resp["error_code"]; exists {
		code, _ = value.(float64)
	} else {
		return resp, nil
	}
	// Error messages and request_params can echo the access token or session key.
	switch code {
	case 5, 27:
		return nil, fmt.Errorf("%w: %w (API code %.0f)", provider.ErrFatalNoStreams, ErrVKAuthFailed, code)
	case 6, 9, 29:
		return nil, fmt.Errorf("%w (API code %.0f)", ErrVKRateLimit, code)
	default:
		return nil, fmt.Errorf("account API error %.0f", code)
	}
}
