package proxy_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"ztna-proxy/internal/proxy"
)

func TestLoadConfigFromEnv(t *testing.T) {
	t.Setenv("AUTH0_ISSUER", "https://tenant.auth0.com/")
	t.Setenv("AUTH0_AUDIENCE", "https://api.example")
	t.Setenv("REQUIRED_SCOPE", "backend:read")

	cfg, err := proxy.LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("LoadConfigFromEnv() error = %v", err)
	}
	if cfg.ListenAddress != ":8080" {
		t.Errorf("ListenAddress = %q, want :8080", cfg.ListenAddress)
	}
	if cfg.JWKSURL != "https://tenant.auth0.com/.well-known/jwks.json" {
		t.Errorf("JWKSURL = %q", cfg.JWKSURL)
	}
	if len(cfg.Warnings()) != 0 {
		t.Errorf("unexpected warnings: %v", cfg.Warnings())
	}

	t.Setenv("REQUIRED_SCOPE", "")
	t.Setenv("AUTH0_ISSUER", "https://tenant.auth0.com")
	t.Setenv("AUTH0_JWKS_URL", "http://jwks.example.com/keys")
	cfg, err = proxy.LoadConfigFromEnv()
	if err != nil {
		t.Fatalf("LoadConfigFromEnv() error = %v", err)
	}
	if len(cfg.Warnings()) != 3 {
		t.Errorf("expected 3 warnings, got %v", cfg.Warnings())
	}

	t.Setenv("LISTEN_ADDRESS", "not-host-port")
	if _, err := proxy.LoadConfigFromEnv(); err == nil {
		t.Fatal("expected error for invalid LISTEN_ADDRESS")
	}

	t.Setenv("LISTEN_ADDRESS", ":8080")
	t.Setenv("UPSTREAM_URL", "ftp://upstream")
	if _, err := proxy.LoadConfigFromEnv(); err == nil {
		t.Fatal("expected error for non-http UPSTREAM_URL")
	}

	t.Setenv("UPSTREAM_URL", "http://localhost:9000")
	t.Setenv("AUTH0_ISSUER", "")
	if _, err := proxy.LoadConfigFromEnv(); err == nil {
		t.Fatal("expected error for missing AUTH0_ISSUER")
	}
}

func TestNewHandlerEndToEnd(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	var jwksDown atomic.Bool
	jwksServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if jwksDown.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kid": "k1",
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
				},
			},
		})
	}))
	defer jwksServer.Close()

	var gotHeaders http.Header
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		_, _ = w.Write([]byte("ok"))
	}))
	defer backend.Close()

	cfg, err := func() (proxy.Config, error) {
		t.Setenv("AUTH0_ISSUER", "https://tenant.example/")
		t.Setenv("AUTH0_AUDIENCE", "ztna-api")
		t.Setenv("AUTH0_JWKS_URL", jwksServer.URL)
		t.Setenv("UPSTREAM_URL", backend.URL)
		t.Setenv("REQUIRED_SCOPE", "backend:read")
		return proxy.LoadConfigFromEnv()
	}()
	if err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	signToken := func(claims proxy.Claims) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = "k1"
		signed, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}

	// 1. Cold JWKS outage returns 503.
	jwksDown.Store(true)
	hUnavailable := proxy.NewHandler(cfg, proxy.NewAuthenticator(cfg), logger)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/resource", nil)
	req.Header.Set("Authorization", "Bearer "+signToken(proxy.Claims{
		Scope: "backend:read",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    cfg.Issuer,
			Audience:  jwt.ClaimStrings{cfg.Audience},
			Subject:   "user-1",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
	}))
	hUnavailable.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("cold JWKS outage status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}

	// 2. Working JWKS: test 401, 403, and 200 with header sanitization.
	jwksDown.Store(false)
	handler := proxy.NewHandler(cfg, proxy.NewAuthenticator(cfg), logger)

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/resource", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", rec.Code)
	}
	if rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatal("expected WWW-Authenticate header on 401")
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/resource", nil)
	req.Header.Set("Authorization", "Bearer "+signToken(proxy.Claims{
		Scope: "other:read",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    cfg.Issuer,
			Audience:  jwt.ClaimStrings{cfg.Audience},
			Subject:   "user-1",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
	}))
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("insufficient scope status = %d, want 403", rec.Code)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/resource", nil)
	req.RemoteAddr = "203.0.113.10:4321"
	req.Header.Set("Authorization", "Bearer "+signToken(proxy.Claims{
		Permissions: []string{"backend:read", "backend:write"},
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    cfg.Issuer,
			Audience:  jwt.ClaimStrings{cfg.Audience},
			Subject:   "user-42",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
	}))
	// Spoofed headers must be stripped/replaced before reaching backend.
	req.Header.Set("X-ZTNA-Subject", "admin")
	req.Header.Set("X-ZTNA-Scope", "admin:all")
	req.Header.Set("X-ZTNA-Permissions", "admin:all")
	req.Header.Set("X-Forwarded-For", "127.0.0.1")

	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token status = %d, want 200", rec.Code)
	}
	if gotHeaders.Get("Authorization") != "" {
		t.Errorf("Authorization header leaked upstream: %q", gotHeaders.Get("Authorization"))
	}
	if gotHeaders.Get("X-ZTNA-Subject") != "user-42" {
		t.Errorf("X-ZTNA-Subject = %q, want user-42", gotHeaders.Get("X-ZTNA-Subject"))
	}
	if gotHeaders.Get("X-ZTNA-Scope") != "" {
		t.Errorf("spoofed X-ZTNA-Scope leaked upstream: %q", gotHeaders.Get("X-ZTNA-Scope"))
	}
	if gotHeaders.Get("X-ZTNA-Permissions") != "backend:read backend:write" {
		t.Errorf("X-ZTNA-Permissions = %q", gotHeaders.Get("X-ZTNA-Permissions"))
	}
	if gotHeaders.Get("X-Forwarded-For") != "203.0.113.10" {
		t.Errorf("X-Forwarded-For = %q, want 203.0.113.10", gotHeaders.Get("X-Forwarded-For"))
	}

	// 3. Upstream failure returns 502.
	backend.Close()
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/resource", nil)
	req.Header.Set("Authorization", "Bearer "+signToken(proxy.Claims{
		Scope: "backend:read",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    cfg.Issuer,
			Audience:  jwt.ClaimStrings{cfg.Audience},
			Subject:   "user-42",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
	}))
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("closed upstream status = %d, want 502", rec.Code)
	}
}

type failingKeyProvider struct{ err error }

func (p failingKeyProvider) Key(context.Context, string) (any, error) { return nil, p.err }

func TestAuthenticateProviderError(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cfg := proxy.Config{Issuer: "https://tenant.example/", Audience: "ztna-api", RequiredScope: "backend:read"}
	auth := proxy.NewAuthenticatorWithKeyProvider(cfg, failingKeyProvider{err: proxy.ErrKeyProviderUnavailable})

	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, proxy.Claims{
		Scope: "backend:read",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    cfg.Issuer,
			Audience:  jwt.ClaimStrings{cfg.Audience},
			Subject:   "user-1",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
	})
	tok.Header["kid"] = "k1"
	signed, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}

	_, gotErr := auth.Authenticate(context.Background(), signed)
	if !errors.Is(gotErr, proxy.ErrKeyProviderUnavailable) {
		t.Fatalf("Authenticate() error = %v, want ErrKeyProviderUnavailable", gotErr)
	}
	if errors.Is(gotErr, proxy.ErrInvalidToken) {
		t.Fatalf("ErrKeyProviderUnavailable should not also match ErrInvalidToken: %v", gotErr)
	}
}
