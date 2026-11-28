package main

import (
	"log/slog"
	"net/http"
	"os"
	"time"

	"ztna-proxy/internal/proxy"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	config, err := proxy.LoadConfigFromEnv()
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(1)
	}

	authenticator := proxy.NewAuthenticator(config)
	handler := proxy.NewHandler(config, authenticator, logger)
	server := &http.Server{
		Addr:              config.ListenAddress,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	logger.Info("proxy listening", "address", config.ListenAddress, "upstream", config.UpstreamURL)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("proxy stopped", "error", err)
		os.Exit(1)
	}
}
