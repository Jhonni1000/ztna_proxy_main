package proxy_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"ztna-proxy/internal/proxy"
)

type testKeyProvider struct{ key *rsa.PublicKey }

func (p testKeyProvider) Key(context.Context, string) (any, error) { return p.key, nil }

func TestAuthenticate(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	config := proxy.Config{Issuer: "https://tenant.example/", Audience: "ztna-api", RequiredScope: "backend:read"}
	authenticator := proxy.NewAuthenticatorWithKeyProvider(config, testKeyProvider{key: &key.PublicKey})

	tests := []struct {
		name    string
		token   bool
		modify  func(*proxy.Claims)
		wantErr error
	}{
		{name: "valid token", token: true, modify: func(c *proxy.Claims) { c.Scope = "backend:read" }},
		{name: "valid permissions claim", token: true, modify: func(c *proxy.Claims) { c.Permissions = []string{"backend:read"} }},
		{name: "missing scope", wantErr: proxy.ErrInsufficientScope},
		{name: "missing token", wantErr: proxy.ErrMissingToken},
		{name: "wrong issuer", modify: func(c *proxy.Claims) {
			c.Scope = "backend:read"
			c.Issuer = "https://other.example/"
		}, wantErr: proxy.ErrInvalidToken},
		{name: "wrong audience", modify: func(c *proxy.Claims) {
			c.Scope = "backend:read"
			c.Audience = jwt.ClaimStrings{"other-api"}
		}, wantErr: proxy.ErrInvalidToken},
		{name: "expired token", modify: func(c *proxy.Claims) {
			c.Scope = "backend:read"
			c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Minute))
		}, wantErr: proxy.ErrInvalidToken},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.wantErr == proxy.ErrMissingToken {
				_, gotErr := authenticator.Authenticate(context.Background(), "")
				if !errors.Is(gotErr, test.wantErr) {
					t.Fatalf("Authenticate() error = %v, want %v", gotErr, test.wantErr)
				}
				return
			}
			claims := proxy.Claims{
				RegisteredClaims: jwt.RegisteredClaims{
					Issuer:    "https://tenant.example/",
					Audience:  jwt.ClaimStrings{"ztna-api"},
					Subject:   "user-123",
					ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
				},
			}
			if test.modify != nil {
				test.modify(&claims)
			}
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
			token.Header["kid"] = "test-key"
			signed, err := token.SignedString(key)
			if err != nil {
				t.Fatal(err)
			}
			_, gotErr := authenticator.Authenticate(context.Background(), signed)
			if test.wantErr == nil && gotErr != nil {
				t.Fatalf("Authenticate() error = %v", gotErr)
			}
			if test.wantErr != nil && !errors.Is(gotErr, test.wantErr) {
				t.Fatalf("Authenticate() error = %v, want %v", gotErr, test.wantErr)
			}
		})
	}
}
