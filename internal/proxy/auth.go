package proxy

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	defaultJWKSMinRefreshWait = 1 * time.Minute
	defaultJWKSCacheTTL       = 30 * time.Minute
)

var (
	ErrMissingToken      = errors.New("missing bearer token")
	ErrInvalidToken      = errors.New("invalid bearer token")
	ErrInsufficientScope = errors.New("insufficient scope")
)

type Claims struct {
	Scope       string   `json:"scope"`
	Permissions []string `json:"permissions"`
	jwt.RegisteredClaims
}

type KeyProvider interface {
	Key(ctx context.Context, keyID string) (any, error)
}

type Authenticator struct {
	issuer      string
	audience    string
	required    string
	keyProvider KeyProvider
}

func NewAuthenticator(config Config) *Authenticator {
	return &Authenticator{
		issuer:   config.Issuer,
		audience: config.Audience,
		required: config.RequiredScope,
		keyProvider: &jwksProvider{
			url:            config.JWKSURL,
			client:         &http.Client{Timeout: 5 * time.Second},
			minRefreshWait: defaultJWKSMinRefreshWait,
			cacheTTL:       defaultJWKSCacheTTL,
		},
	}
}

func NewAuthenticatorWithKeyProvider(config Config, provider KeyProvider) *Authenticator {
	return &Authenticator{
		issuer:      config.Issuer,
		audience:    config.Audience,
		required:    config.RequiredScope,
		keyProvider: provider,
	}
}

func (a *Authenticator) Authenticate(ctx context.Context, tokenString string) (*Claims, error) {
	if tokenString == "" {
		return nil, ErrMissingToken
	}

	claims := &Claims{}
	token, err := jwt.ParseWithClaims(
		tokenString,
		claims,
		func(token *jwt.Token) (any, error) {
			keyID, ok := token.Header["kid"].(string)
			if !ok || keyID == "" {
				return nil, fmt.Errorf("%w: missing kid", ErrInvalidToken)
			}
			return a.keyProvider.Key(ctx, keyID)
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithIssuer(a.issuer),
		jwt.WithAudience(a.audience),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !token.Valid {
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	if a.required != "" && !hasScope(claims, a.required) {
		return nil, ErrInsufficientScope
	}
	return claims, nil
}

func hasScope(claims *Claims, required string) bool {
	for _, scope := range strings.Fields(claims.Scope) {
		if scope == required {
			return true
		}
	}
	for _, permission := range claims.Permissions {
		if permission == required {
			return true
		}
	}
	return false
}

type jwksProvider struct {
	url            string
	client         *http.Client
	mu             sync.RWMutex
	refreshMu      sync.Mutex
	keys           map[string]*rsa.PublicKey
	lastRefresh    time.Time
	minRefreshWait time.Duration
	cacheTTL       time.Duration
}

type jwksDocument struct {
	Keys []json.RawMessage `json:"keys"`
}

type jwk struct {
	Kid string   `json:"kid"`
	Kty string   `json:"kty"`
	Use string   `json:"use"`
	N   string   `json:"n"`
	E   string   `json:"e"`
	X5c []string `json:"x5c"`
}

func (p *jwksProvider) Key(ctx context.Context, keyID string) (any, error) {
	p.mu.RLock()
	key := p.keys[keyID]
	stale := !p.lastRefresh.IsZero() && time.Since(p.lastRefresh) > p.cacheTTL
	p.mu.RUnlock()

	if key != nil && !stale {
		return key, nil
	}

	if err := p.refresh(ctx); err != nil {
		return nil, err
	}

	p.mu.RLock()
	defer p.mu.RUnlock()
	key = p.keys[keyID]
	if key == nil {
		return nil, fmt.Errorf("JWKS key %q not found", keyID)
	}
	return key, nil
}

func (p *jwksProvider) refresh(ctx context.Context) error {
	if p.url == "" {
		return errors.New("AUTH0_JWKS_URL is required")
	}

	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()

	// Cooldown & double-check: prevents thundering herd and random-kid DoS.
	p.mu.RLock()
	recentlyRefreshed := !p.lastRefresh.IsZero() && time.Since(p.lastRefresh) < p.minRefreshWait
	p.mu.RUnlock()
	if recentlyRefreshed {
		return nil
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url, nil)
	if err != nil {
		return err
	}
	response, err := p.client.Do(request)
	if err != nil {
		return fmt.Errorf("fetch JWKS: %w", err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch JWKS: unexpected status %s", response.Status)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read JWKS: %w", err)
	}

	var document jwksDocument
	if err := json.Unmarshal(body, &document); err != nil {
		return fmt.Errorf("decode JWKS: %w", err)
	}

	keys := make(map[string]*rsa.PublicKey, len(document.Keys))
	for _, raw := range document.Keys {
		var item jwk
		if err := json.Unmarshal(raw, &item); err != nil {
			continue
		}
		if item.Kid == "" || item.Kty != "RSA" || (item.Use != "" && item.Use != "sig") {
			continue
		}
		key, err := parseRSAKey(item)
		if err != nil {
			continue
		}
		keys[item.Kid] = key
	}

	if len(keys) == 0 {
		return errors.New("JWKS contained no usable RSA signing keys")
	}

	p.mu.Lock()
	p.keys = keys
	p.lastRefresh = time.Now()
	p.mu.Unlock()
	return nil
}

func parseRSAKey(item jwk) (*rsa.PublicKey, error) {
	if item.Kty != "RSA" {
		return nil, fmt.Errorf("unsupported key type %q", item.Kty)
	}
	if len(item.X5c) > 0 {
		der, err := base64.StdEncoding.DecodeString(item.X5c[0])
		if err != nil {
			return nil, err
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		key, ok := certificate.PublicKey.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("certificate key is not RSA")
		}
		return key, nil
	}

	n, err := base64.RawURLEncoding.DecodeString(item.N)
	if err != nil || len(n) == 0 {
		return nil, fmt.Errorf("invalid RSA modulus: %w", err)
	}
	e, err := base64.RawURLEncoding.DecodeString(item.E)
	if err != nil {
		return nil, err
	}
	if len(e) == 0 || len(e) > 4 {
		return nil, errors.New("invalid RSA exponent length")
	}

	exponent := 0
	for _, b := range e {
		exponent = exponent<<8 | int(b)
	}
	if exponent == 0 {
		return nil, errors.New("invalid RSA exponent")
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: exponent}, nil
}
