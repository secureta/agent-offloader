package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// DiscoveryDocument is the subset of OIDC Discovery metadata needed for PKCE login.
type DiscoveryDocument struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// LocalSession stores the user's OIDC login session on their local PC so CLI
// commands do not require manually exporting OFFLOADER_TOKEN.
type LocalSession struct {
	Issuer       string    `json:"issuer"`
	ClientID     string    `json:"client_id"`
	Server       string    `json:"server,omitempty"`
	IDToken      string    `json:"id_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// LoginConfig configures an interactive OIDC Authorization Code + PKCE login.
type LoginConfig struct {
	Issuer       string
	ClientID     string
	Server       string
	CallbackPort int
	Scopes       []string
	// OpenBrowser overrides the default browser opener (useful in tests).
	OpenBrowser func(authURL string) error
	// HTTPClient overrides the default HTTP client (useful in tests).
	HTTPClient *http.Client
}

type tokenResponse struct {
	IDToken      string `json:"id_token"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
}

// DefaultSessionPath returns ~/.config/agent-offloader/session.json.
func DefaultSessionPath() (string, error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(cfgDir, "agent-offloader", "session.json"), nil
}

// Discover fetches <issuer>/.well-known/openid-configuration.
func Discover(ctx context.Context, client *http.Client, issuer string) (*DiscoveryDocument, error) {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	u := strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch oidc discovery %s: %w", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("oidc discovery %s returned %d: %s", u, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var doc DiscoveryDocument
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode oidc discovery: %w", err)
	}
	if doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "" {
		return nil, errors.New("oidc discovery missing authorization_endpoint or token_endpoint")
	}
	return &doc, nil
}

// LoginPKCE runs an interactive OIDC Authorization Code + PKCE (S256) flow
// suitable for public clients such as Pocket ID.
func LoginPKCE(ctx context.Context, cfg LoginConfig) (*LocalSession, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" {
		return nil, errors.New("issuer and client_id are required")
	}
	if cfg.CallbackPort <= 0 {
		cfg.CallbackPort = 8400
	}
	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "email", "profile", "offline_access"}
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	doc, err := Discover(ctx, client, cfg.Issuer)
	if err != nil {
		return nil, err
	}

	verifier, err := randomBase64URL(32)
	if err != nil {
		return nil, err
	}
	challenge := pkceChallengeS256(verifier)
	state, err := randomBase64URL(16)
	if err != nil {
		return nil, err
	}
	nonce, err := randomBase64URL(16)
	if err != nil {
		return nil, err
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.CallbackPort))
	if err != nil {
		return nil, fmt.Errorf("listen on callback port %d: %w", cfg.CallbackPort, err)
	}
	defer ln.Close()

	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/callback", cfg.CallbackPort)

	type cbResult struct {
		code string
		err  error
	}
	resCh := make(chan cbResult, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if errParam := q.Get("error"); errParam != "" {
			desc := q.Get("error_description")
			http.Error(w, "Authentication failed: "+errParam, http.StatusBadRequest)
			resCh <- cbResult{err: fmt.Errorf("oidc error %s: %s", errParam, desc)}
			return
		}
		if q.Get("state") != state {
			http.Error(w, "Invalid OAuth state", http.StatusBadRequest)
			resCh <- cbResult{err: errors.New("state mismatch in OIDC callback")}
			return
		}
		code := q.Get("code")
		if code == "" {
			http.Error(w, "Missing authorization code", http.StatusBadRequest)
			resCh <- cbResult{err: errors.New("missing authorization code")}
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<html><body><h2>Authentication successful</h2><p>You can close this tab and return to your terminal.</p></body></html>")
		resCh <- cbResult{code: code}
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	authURL, err := buildAuthURL(doc.AuthorizationEndpoint, cfg.ClientID, redirectURI, scopes, state, nonce, challenge)
	if err != nil {
		return nil, err
	}

	opener := cfg.OpenBrowser
	if opener == nil {
		opener = openBrowser
	}
	fmt.Fprintf(os.Stderr, "Opening browser for OIDC login...\nIf it does not open automatically, visit:\n  %s\n", authURL)
	_ = opener(authURL)

	var code string
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("login cancelled or timed out: %w", ctx.Err())
	case res := <-resCh:
		if res.err != nil {
			return nil, res.err
		}
		code = res.code
	}

	tokResp, err := exchangeCode(ctx, client, doc.TokenEndpoint, cfg.ClientID, redirectURI, code, verifier)
	if err != nil {
		return nil, err
	}
	if tokResp.IDToken == "" {
		return nil, errors.New("token endpoint did not return an id_token")
	}

	expiresIn := tokResp.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 3600
	}
	return &LocalSession{
		Issuer:       strings.TrimRight(cfg.Issuer, "/"),
		ClientID:     cfg.ClientID,
		Server:       strings.TrimRight(cfg.Server, "/"),
		IDToken:      tokResp.IDToken,
		RefreshToken: tokResp.RefreshToken,
		ExpiresAt:    time.Now().UTC().Add(time.Duration(expiresIn) * time.Second),
	}, nil
}

// RefreshLocalSession exchanges a stored refresh_token for a fresh id_token.
func RefreshLocalSession(ctx context.Context, client *http.Client, sess *LocalSession) (*LocalSession, error) {
	if sess == nil || sess.RefreshToken == "" {
		return nil, errors.New("no refresh_token available; run `offloader login` again")
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	doc, err := Discover(ctx, client, sess.Issuer)
	if err != nil {
		return nil, err
	}

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {sess.ClientID},
		"refresh_token": {sess.RefreshToken},
	}
	tokResp, err := postTokenForm(ctx, client, doc.TokenEndpoint, form)
	if err != nil {
		return nil, err
	}
	if tokResp.IDToken == "" {
		return nil, errors.New("refresh response did not contain an id_token")
	}

	updated := *sess
	updated.IDToken = tokResp.IDToken
	if tokResp.RefreshToken != "" {
		updated.RefreshToken = tokResp.RefreshToken
	}
	expiresIn := tokResp.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 3600
	}
	updated.ExpiresAt = time.Now().UTC().Add(time.Duration(expiresIn) * time.Second)
	return &updated, nil
}

// SaveLocalSession writes sess to path with 0600 permissions.
func SaveLocalSession(path string, sess *LocalSession) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadLocalSession reads a LocalSession from path.
func LoadLocalSession(path string) (*LocalSession, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var sess LocalSession
	if err := json.Unmarshal(b, &sess); err != nil {
		return nil, err
	}
	return &sess, nil
}

func buildAuthURL(endpoint, clientID, redirectURI string, scopes []string, state, nonce, challenge string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func exchangeCode(ctx context.Context, client *http.Client, tokenEndpoint, clientID, redirectURI, code, verifier string) (*tokenResponse, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"redirect_uri":  {redirectURI},
		"code":          {code},
		"code_verifier": {verifier},
	}
	return postTokenForm(ctx, client, tokenEndpoint, form)
}

func postTokenForm(ctx context.Context, client *http.Client, tokenEndpoint string, form url.Values) (*tokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token request failed: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var tr tokenResponse
	if err := json.Unmarshal(raw, &tr); err != nil {
		return nil, fmt.Errorf("parse token response (%d): %w", resp.StatusCode, err)
	}
	if resp.StatusCode >= 300 || tr.Error != "" {
		return nil, fmt.Errorf("token endpoint error (%d): %s %s", resp.StatusCode, tr.Error, tr.ErrorDesc)
	}
	return &tr, nil
}

func pkceChallengeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func randomBase64URL(n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func openBrowser(u string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", u).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start()
	default:
		return exec.Command("xdg-open", u).Start()
	}
}
