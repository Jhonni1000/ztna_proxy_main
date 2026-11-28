package proxy

import (
	"errors"
	"fmt"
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
		ListenAddress: envOrDefault("LISTEN_ADDRESS", ":8080"),
		UpstreamURL:   upstreamURL,
		Issuer:        issuer,
		Audience:      audience,
		JWKSURL:       jwksURL,
		RequiredScope: strings.TrimSpace(os.Getenv("REQUIRED_SCOPE")),
	}, nil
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
