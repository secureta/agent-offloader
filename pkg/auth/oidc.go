package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
)

// Identity represents an authenticated user and their deterministic, isolated
// Kubernetes Namespace.
type Identity struct {
	Issuer    string
	Subject   string
	Email     string
	UserHash  string
	Namespace string
}

// NamespaceForUser derives a deterministic, DNS-label-safe Kubernetes Namespace
// name from the OIDC issuer and subject so two distinct users never collide.
func NamespaceForUser(issuer, subject string) (namespace string, hash string) {
	sum := sha256.Sum256([]byte(issuer + "\x00" + subject))
	hash = hex.EncodeToString(sum[:])[:12]
	return "agent-u-" + hash, hash
}

// Verifier validates a bearer token and returns the caller's Identity.
type Verifier interface {
	Verify(ctx context.Context, token string) (*Identity, error)
}

// OIDCVerifier verifies OIDC ID/access JWTs against an OIDC provider's JWKS.
type OIDCVerifier struct {
	issuer   string
	verifier *oidc.IDTokenVerifier
}

// NewOIDCVerifier initializes an OIDCVerifier using OIDC Discovery.
func NewOIDCVerifier(ctx context.Context, issuerURL, clientID string) (*OIDCVerifier, error) {
	provider, err := oidc.NewProvider(ctx, issuerURL)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery for %s: %w", issuerURL, err)
	}
	cfg := &oidc.Config{
		ClientID:          clientID,
		SkipClientIDCheck: clientID == "",
	}
	return &OIDCVerifier{
		issuer:   issuerURL,
		verifier: provider.Verifier(cfg),
	}, nil
}

func (v *OIDCVerifier) Verify(ctx context.Context, rawToken string) (*Identity, error) {
	tok, err := v.verifier.Verify(ctx, rawToken)
	if err != nil {
		return nil, fmt.Errorf("verify oidc token: %w", err)
	}
	var claims struct {
		Email string `json:"email"`
	}
	_ = tok.Claims(&claims)

	ns, hash := NamespaceForUser(tok.Issuer, tok.Subject)
	return &Identity{
		Issuer:    tok.Issuer,
		Subject:   tok.Subject,
		Email:     claims.Email,
		UserHash:  hash,
		Namespace: ns,
	}, nil
}

// DevVerifier is an opt-in local development verifier (enabled only via --dev-auth)
// that accepts bearer tokens of the form "dev:<username>" to test multi-tenant
// Namespace isolation without an external IdP.
type DevVerifier struct{}

func (DevVerifier) Verify(_ context.Context, rawToken string) (*Identity, error) {
	if !strings.HasPrefix(rawToken, "dev:") {
		return nil, errors.New("dev-auth requires bearer token formatted as dev:<username>")
	}
	user := strings.TrimSpace(strings.TrimPrefix(rawToken, "dev:"))
	if user == "" {
		return nil, errors.New("empty username in dev token")
	}
	ns, hash := NamespaceForUser("https://dev.local", user)
	return &Identity{
		Issuer:    "https://dev.local",
		Subject:   user,
		Email:     user + "@dev.local",
		UserHash:  hash,
		Namespace: ns,
	}, nil
}

type ctxKey struct{}

// WithIdentity attaches id to ctx.
func WithIdentity(ctx context.Context, id *Identity) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// FromContext retrieves the authenticated Identity from ctx.
func FromContext(ctx context.Context) (*Identity, bool) {
	id, ok := ctx.Value(ctxKey{}).(*Identity)
	return id, ok && id != nil
}

// Middleware authenticates every HTTP request and attaches the verified Identity.
func Middleware(v Verifier, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := extractBearerToken(r)
		if token == "" {
			http.Error(w, `{"error":"missing bearer token"}`, http.StatusUnauthorized)
			return
		}
		id, err := v.Verify(r.Context(), token)
		if err != nil {
			http.Error(w, fmt.Sprintf(`{"error":"unauthorized: %v"}`, err), http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), id)))
	})
}

func extractBearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	}
	return ""
}
