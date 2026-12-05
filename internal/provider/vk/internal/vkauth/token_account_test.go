package vkauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/samosvalishe/free-turn-proxy/internal/provider"
)

type accountTestHTTP struct {
	tlsclient.HttpClient
	do func(*fhttp.Request) (*fhttp.Response, error)
}

func (c accountTestHTTP) Do(req *fhttp.Request) (*fhttp.Response, error) { return c.do(req) }

func TestAccountTokenChainUsesExistingCall(t *testing.T) {
	t.Parallel()
	c := New(Config{Token: "vk1.test+token/&"})
	var methods []string
	httpClient := accountTestHTTP{do: func(req *fhttp.Request) (*fhttp.Response, error) {
		if req.Method != fhttp.MethodPost {
			t.Fatal("account request must be POST")
		}
		if err := req.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(req.URL.String(), c.token) {
			t.Fatal("token leaked into URL")
		}
		var body string
		switch req.URL.Path {
		case "/method/calls.getCallPreview":
			methods = append(methods, "preview")
			if req.PostForm.Get("access_token") != c.token || req.PostForm.Get("vk_join_link") != "https://vk.ru/call/join/EXISTING" {
				t.Fatal("preview did not use token and existing call link")
			}
			body = `{"response":{"call_id":"existing-call"}}`
		case "/method/messages.getCallToken":
			methods = append(methods, "token")
			if req.PostForm.Get("access_token") != c.token || req.PostForm.Get("env") != "production" {
				t.Fatal("invalid call token request")
			}
			body = `{"response":{"token":"calls-auth-token"}}`
		case "/fb.do":
			method := req.PostForm.Get("method")
			methods = append(methods, method)
			if req.PostForm.Get("access_token") != "" {
				t.Fatal("VK access token sent to Calls server")
			}
			switch method {
			case "auth.anonymLogin":
				var data struct {
					Token    string `json:"auth_token"`
					Version  int    `json:"version"`
					DeviceID string `json:"device_id"`
				}
				if err := json.Unmarshal([]byte(req.PostForm.Get("session_data")), &data); err != nil {
					t.Fatal(err)
				}
				if data.Token != "calls-auth-token" || data.Version != 3 || data.DeviceID == "" || data.DeviceID != req.PostForm.Get("device_id") {
					t.Fatal("account call token missing from session data")
				}
				body = `{"session_key":"calls-session-key"}`
			case "vchat.getConversationParams":
				if req.PostForm.Get("conversationId") != "existing-call" || req.PostForm.Get("session_key") != "calls-session-key" {
					t.Fatal("parameters requested for a different call or session")
				}
				body = `{"turn_server":{"username":"turn-user","credential":"turn-pass","urls":["turn:192.0.2.1:19302?transport=udp"]}}`
			default:
				t.Fatalf("unexpected Calls method: %s", method)
			}
		default:
			t.Fatal("unexpected request endpoint")
		}
		return &fhttp.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(fhttp.Header)}, nil
	}}
	u, p, addrs, err := c.getAccountTokenChain(context.Background(), httpClient, c.currentPersona(), "EXISTING", 1)
	if err != nil {
		t.Fatal(err)
	}
	if u != "turn-user" || p != "turn-pass" || !reflect.DeepEqual(addrs, []string{"192.0.2.1:19302"}) {
		t.Fatal("unexpected TURN credentials")
	}
	if !reflect.DeepEqual(methods, []string{"preview", "token", "auth.anonymLogin", "vchat.getConversationParams"}) {
		t.Fatalf("unexpected request sequence: %v", methods)
	}
}

func TestAccountErrorsDoNotExposeTokens(t *testing.T) {
	t.Parallel()
	for _, body := range []string{
		`{"error":{"error_code":5,"error_msg":"secret-token","request_params":[{"value":"secret-token"}]}}`,
		`{"error_code":104,"error_msg":"secret-session"}`,
	} {
		c := New(Config{Token: "secret-token"})
		calls := 0
		httpClient := accountTestHTTP{do: func(*fhttp.Request) (*fhttp.Response, error) {
			calls++
			return &fhttp.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(fhttp.Header)}, nil
		}}
		_, _, _, err := c.getAccountTokenChain(context.Background(), httpClient, c.currentPersona(), "EXISTING", 1)
		if err == nil || calls != 1 || strings.Contains(err.Error(), "secret-") {
			t.Fatalf("unsafe error handling: calls=%d err=%v", calls, err)
		}
		if strings.Contains(body, `"error_code":5`) && (!errors.Is(err, ErrVKAuthFailed) || !errors.Is(err, provider.ErrFatalNoStreams)) {
			t.Fatal("invalid access token must be a fatal auth error")
		}
	}
}

func TestAccountTokenDoesNotRetryAnonymousApplications(t *testing.T) {
	t.Parallel()
	c := New(Config{Token: "vk1.test-token"})
	calls := 0
	c.tokenChain = func(context.Context, string, int, VKCredentials, tlsclient.CookieJar) (string, string, []string, error) {
		calls++
		return "", "", nil, ErrVKAuthFailed
	}
	_, _, _, err := c.fetch(context.Background(), "EXISTING", 1)
	if !errors.Is(err, ErrVKAuthFailed) || calls != 1 {
		t.Fatalf("account auth retried anonymous applications: calls=%d err=%v", calls, err)
	}
}

func TestAccountCredentialCacheIsolation(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), CredentialsStateFile)
	for _, tc := range []struct {
		token string
		user  string
		fetch bool
	}{
		{"", "anonymous", true},
		{"vk1.first-test-token", "account-a", true},
		{"vk1.second-test-token", "account-b", true},
		{"vk1.first-test-token", "account-a", false},
		{"", "anonymous", false},
	} {
		c := New(Config{Token: tc.token, CredentialPaths: []string{path}})
		c.tokenChain = func(context.Context, string, int, VKCredentials, tlsclient.CookieJar) (string, string, []string, error) {
			if !tc.fetch {
				t.Fatal("persisted credentials not restored")
			}
			return tc.user, "password", []string{"192.0.2.1:19302"}, nil
		}
		u, _, _, _, err := c.GetCredentials(context.Background(), "EXISTING", 1)
		if err != nil || u != tc.user {
			t.Fatalf("wrong account cache: user=%s err=%v", u, err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "vk1.") {
		t.Fatal("access token persisted to TURN cache")
	}
	// Invalidating one account must leave the anonymous entry intact.
	c := New(Config{Token: "vk1.first-test-token", CredentialPaths: []string{path}})
	_, _, _, _, _ = c.GetCredentials(context.Background(), "EXISTING", 1)
	c.DropCredentials(1)
	if _, ok := c.creds.load(0, "EXISTING", time.Now()); ok {
		t.Fatal("account cache was not invalidated")
	}
	if _, ok := (credentialsStore{paths: []string{path}}).load(0, "EXISTING", time.Now()); !ok {
		t.Fatal("anonymous cache was invalidated with account cache")
	}
}
