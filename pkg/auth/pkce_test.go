package auth

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"
)

func TestLoginPKCEAndRefresh(t *testing.T) {
	var savedChallenge string
	var srv *httptest.Server

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(DiscoveryDocument{
			Issuer:                srv.URL,
			AuthorizationEndpoint: srv.URL + "/authorize",
			TokenEndpoint:         srv.URL + "/api/oidc/token",
			JWKSURI:               srv.URL + "/.well-known/jwks.json",
		})
	})
	mux.HandleFunc("/api/oidc/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			verifier := r.Form.Get("code_verifier")
			if pkceChallengeS256(verifier) != savedChallenge {
				http.Error(w, `{"error":"invalid_grant","error_description":"pkce mismatch"}`, http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id_token":      "eyJ.mock.idtoken.v1",
				"refresh_token": "rt_mock_1",
				"expires_in":    3600,
			})
		case "refresh_token":
			if r.Form.Get("refresh_token") != "rt_mock_1" {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id_token":      "eyJ.mock.idtoken.v2",
				"refresh_token": "rt_mock_2",
				"expires_in":    3600,
			})
		default:
			http.Error(w, `{"error":"unsupported_grant_type"}`, http.StatusBadRequest)
		}
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	// Pick a free callback port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cbPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	sess, err := LoginPKCE(ctx, LoginConfig{
		Issuer:       srv.URL,
		ClientID:     "pocket-id-cli",
		Server:       "https://offloader.example.com",
		CallbackPort: cbPort,
		HTTPClient:   srv.Client(),
		OpenBrowser: func(authURL string) error {
			// Simulate browser completing Passkey login and redirecting to /callback.
			u, err := url.Parse(authURL)
			if err != nil {
				return err
			}
			q := u.Query()
			savedChallenge = q.Get("code_challenge")
			cbURL := q.Get("redirect_uri") + "?code=authcode123&state=" + url.QueryEscape(q.Get("state"))
			go func() {
				resp, err := http.Get(cbURL)
				if err == nil {
					_ = resp.Body.Close()
				}
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("LoginPKCE: %v", err)
	}
	if sess.IDToken != "eyJ.mock.idtoken.v1" || sess.RefreshToken != "rt_mock_1" {
		t.Fatalf("unexpected session: %+v", sess)
	}

	// Save & reload session from disk.
	sessPath := filepath.Join(t.TempDir(), "session.json")
	if err := SaveLocalSession(sessPath, sess); err != nil {
		t.Fatalf("SaveLocalSession: %v", err)
	}
	loaded, err := LoadLocalSession(sessPath)
	if err != nil {
		t.Fatalf("LoadLocalSession: %v", err)
	}
	if loaded.IDToken != sess.IDToken {
		t.Fatalf("loaded token mismatch: %q != %q", loaded.IDToken, sess.IDToken)
	}

	// Refresh token flow.
	refreshed, err := RefreshLocalSession(ctx, srv.Client(), loaded)
	if err != nil {
		t.Fatalf("RefreshLocalSession: %v", err)
	}
	if refreshed.IDToken != "eyJ.mock.idtoken.v2" || refreshed.RefreshToken != "rt_mock_2" {
		t.Fatalf("unexpected refreshed session: %+v", refreshed)
	}
}
