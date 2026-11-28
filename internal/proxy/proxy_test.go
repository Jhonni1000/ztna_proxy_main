package proxy

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestExtractBearerToken(t *testing.T) {
	tests := []struct {
		header string
		want   string
	}{
		{header: "Bearer token-123", want: "token-123"},
		{header: "  bearer   token-123  ", want: "token-123"},
		{header: "Basic dXNlcjpwYXNz", want: ""},
		{header: "Bearer", want: ""},
		{header: "", want: ""},
	}

	for _, tc := range tests {
		if got := extractBearerToken(tc.header); got != tc.want {
			t.Errorf("extractBearerToken(%q) = %q, want %q", tc.header, got, tc.want)
		}
	}
}

func TestParseRSAKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	nEnc := base64.RawURLEncoding.EncodeToString(key.N.Bytes())
	eBytes := big.NewInt(int64(key.E)).Bytes()
	eEnc := base64.RawURLEncoding.EncodeToString(eBytes)

	parsed, err := parseRSAKey(jwk{Kid: "k1", Kty: "RSA", N: nEnc, E: eEnc})
	if err != nil {
		t.Fatalf("parseRSAKey(n/e) error = %v", err)
	}
	if !parsed.Equal(&key.PublicKey) {
		t.Fatal("parseRSAKey(n/e) returned mismatched public key")
	}

	// Verify x5c certificate path as well.
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	x5cParsed, err := parseRSAKey(jwk{
		Kid: "k2",
		Kty: "RSA",
		X5c: []string{base64.StdEncoding.EncodeToString(der)},
	})
	if err != nil {
		t.Fatalf("parseRSAKey(x5c) error = %v", err)
	}
	if !x5cParsed.Equal(&key.PublicKey) {
		t.Fatal("parseRSAKey(x5c) returned mismatched public key")
	}

	if _, err := parseRSAKey(jwk{Kty: "EC"}); err == nil {
		t.Fatal("expected error for non-RSA key")
	}
	if _, err := parseRSAKey(jwk{Kty: "RSA", N: nEnc, E: base64.RawURLEncoding.EncodeToString([]byte{2})}); err == nil {
		t.Fatal("expected error for even RSA exponent")
	}
}

func TestJWKSProviderCachingAndFallback(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	var failRequests atomic.Bool
	var requestCount atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		if failRequests.Load() {
			http.Error(w, "jwks down", http.StatusInternalServerError)
			return
		}
		doc := map[string]any{
			"keys": []map[string]any{
				{
					"kid": "good-kid",
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
				},
				{
					"kid": "enc-kid",
					"kty": "RSA",
					"use": "enc",
					"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
				},
			},
		}
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer server.Close()

	provider := &jwksProvider{
		url:            server.URL,
		client:         server.Client(),
		minRefreshWait: time.Minute,
		cacheTTL:       30 * time.Minute,
		fetchTimeout:   2 * time.Second,
	}

	gotKey, err := provider.Key(context.Background(), "good-kid")
	if err != nil {
		t.Fatalf("Key(good-kid) error = %v", err)
	}
	rsaKey, ok := gotKey.(*rsa.PublicKey)
	if !ok || !rsaKey.Equal(&key.PublicKey) {
		t.Fatal("Key(good-kid) returned unexpected key")
	}

	// Unknown or enc-only kid should fail without hitting JWKS again during cooldown.
	if _, err := provider.Key(context.Background(), "enc-kid"); err == nil || errors.Is(err, ErrKeyProviderUnavailable) {
		t.Fatalf("Key(enc-kid) error = %v, want key-not-found error", err)
	}
	if _, err := provider.Key(context.Background(), "unknown"); err == nil || errors.Is(err, ErrKeyProviderUnavailable) {
		t.Fatalf("Key(unknown) error = %v, want key-not-found error", err)
	}
	if got := requestCount.Load(); got != 1 {
		t.Fatalf("expected 1 JWKS fetch during cooldown, got %d", got)
	}

	// Simulate expired cache TTL with JWKS outage: cached key should still be served.
	provider.mu.Lock()
	provider.lastRefresh = time.Now().Add(-time.Hour)
	provider.mu.Unlock()
	failRequests.Store(true)

	if _, err := provider.Key(context.Background(), "good-kid"); err != nil {
		t.Fatalf("expected stale cached key fallback on JWKS outage, got error = %v", err)
	}

	// Cold provider during JWKS outage must return ErrKeyProviderUnavailable.
	coldProvider := &jwksProvider{
		url:            server.URL,
		client:         server.Client(),
		minRefreshWait: time.Minute,
		cacheTTL:       30 * time.Minute,
		fetchTimeout:   2 * time.Second,
	}
	if _, err := coldProvider.Key(context.Background(), "good-kid"); !errors.Is(err, ErrKeyProviderUnavailable) {
		t.Fatalf("coldProvider.Key() error = %v, want ErrKeyProviderUnavailable", err)
	}
}
