package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"
)

type claimsContextKey struct{}

func NewHandler(config Config, authenticator *Authenticator, logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 10 * time.Second

	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(config.UpstreamURL)
			// Strip untrusted client forwarding headers before SetXForwarded populates them.
			pr.Out.Header.Del("X-Forwarded-For")
			pr.Out.Header.Del("X-Forwarded-Host")
			pr.Out.Header.Del("X-Forwarded-Proto")
			pr.SetXForwarded()
			// Never forward raw client credentials or client-spoofed ZTNA identity headers upstream.
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del("X-ZTNA-Subject")
			pr.Out.Header.Del("X-ZTNA-Scope")
			pr.Out.Header.Del("X-ZTNA-Permissions")
			if claims, ok := pr.In.Context().Value(claimsContextKey{}).(*Claims); ok && claims != nil {
				if claims.Subject != "" {
					pr.Out.Header.Set("X-ZTNA-Subject", claims.Subject)
				}
				if claims.Scope != "" {
					pr.Out.Header.Set("X-ZTNA-Scope", claims.Scope)
				}
				if len(claims.Permissions) > 0 {
					pr.Out.Header.Set("X-ZTNA-Permissions", strings.Join(claims.Permissions, " "))
				}
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logger.Error("upstream proxy error",
				"method", r.Method,
				"path", r.URL.Path,
				"remote_addr", r.RemoteAddr,
				"error", err.Error(),
			)
			http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		},
	}

	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		token := extractBearerToken(request.Header.Get("Authorization"))

		claims, err := authenticator.Authenticate(request.Context(), token)
		if err != nil {
			status := http.StatusUnauthorized
			switch {
			case errors.Is(err, ErrKeyProviderUnavailable):
				status = http.StatusServiceUnavailable
			case errors.Is(err, ErrInsufficientScope):
				status = http.StatusForbidden
			default:
				writer.Header().Set("WWW-Authenticate", `Bearer realm="ztna-proxy"`)
			}

			logFn := logger.Warn
			if status == http.StatusServiceUnavailable {
				logFn = logger.Error
			}
			logFn("request denied",
				"method", request.Method,
				"path", request.URL.Path,
				"remote_addr", request.RemoteAddr,
				"user_agent", request.UserAgent(),
				"status", status,
				"reason", err.Error(),
			)
			http.Error(writer, http.StatusText(status), status)
			return
		}

		logger.Info("request allowed",
			"method", request.Method,
			"path", request.URL.Path,
			"remote_addr", request.RemoteAddr,
			"subject", claims.Subject,
		)

		ctx := context.WithValue(request.Context(), claimsContextKey{}, claims)
		proxy.ServeHTTP(writer, request.WithContext(ctx))
	})
}

func extractBearerToken(header string) string {
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}
