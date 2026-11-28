package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

type Config struct {
	ListenAddress string
	UpstreamURL   *url.URL
	Issuer        string
	Audience      string
	JWKSURL       string
	RequiredScope string
}

func LoadConfigFromEnv() (Config, error) {
	listenAddr := envOrDefault("LISTEN_ADDRESS", ":8080")
	if _, _, err := net.SplitHostPort(listenAddr); err != nil {
		return Config{}, fmt.Errorf("LISTEN_ADDRESS must be a valid host:port: %w", err)
	}

	upstream := envOrDefault("UPSTREAM_URL", "http://localhost:9000")
	upstreamURL, err := parseHTTPURL("UPSTREAM_URL", upstream)
	if err != nil {
		return Config{}, err
	}

	issuer := strings.TrimSpace(os.Getenv("AUTH0_ISSUER"))
	if issuer == "" {
		return Config{}, errors.New("AUTH0_ISSUER is required")
	}

	audience := strings.TrimSpace(os.Getenv("AUTH0_AUDIENCE"))
	if audience == "" {
		return Config{}, errors.New("AUTH0_AUDIENCE is required")
	}

	jwksURL := strings.TrimSpace(os.Getenv("AUTH0_JWKS_URL"))
	if jwksURL == "" {
		jwksURL = strings.TrimRight(issuer, "/") + "/.well-known/jwks.json"
	}
	if _, err := parseHTTPURL("AUTH0_JWKS_URL", jwksURL); err != nil {
		return Config{}, err
	}

	return Config{
		ListenAddress: listenAddr,
		UpstreamURL:   upstreamURL,
		Issuer:        issuer,
		Audience:      audience,
		JWKSURL:       jwksURL,
		RequiredScope: strings.TrimSpace(os.Getenv("REQUIRED_SCOPE")),
	}, nil
}

// Warnings returns non-fatal configuration advisories for startup logging.
func (c Config) Warnings() []string {
	var warnings []string
	if c.RequiredScope == "" {
		warnings = append(warnings, "REQUIRED_SCOPE is empty; scope enforcement is disabled")
	}
	if strings.Contains(c.Issuer, ".auth0.com") && !strings.HasSuffix(c.Issuer, "/") {
		warnings = append(warnings, "AUTH0_ISSUER has no trailing slash; Auth0 iss claims normally end with '/'")
	}
	if parsed, err := url.Parse(c.JWKSURL); err == nil && parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		warnings = append(warnings, "AUTH0_JWKS_URL uses plain http for a non-loopback host")
	}
	return warnings
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func parseHTTPURL(name, raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("%s must be a valid http or https URL", name)
	}
	return parsed, nil
}

func envOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}
