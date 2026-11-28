package proxy

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"strings"
)

func NewHandler(config Config, authenticator *Authenticator, logger *slog.Logger) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}

	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(config.UpstreamURL)
			pr.SetXForwarded()
			// Never forward raw client credentials to the upstream backend.
			pr.Out.Header.Del("Authorization")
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
			if errors.Is(err, ErrInsufficientScope) {
				status = http.StatusForbidden
			} else {
				writer.Header().Set("WWW-Authenticate", `Bearer realm="ztna-proxy"`)
			}

			logger.Warn("request denied",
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

		// Clone request headers safely and inject verified identity for the backend.
		outReq := request.Clone(request.Context())
		outReq.Header.Del("X-ZTNA-Subject")
		outReq.Header.Del("X-ZTNA-Scope")
		outReq.Header.Set("X-ZTNA-Subject", claims.Subject)
		if claims.Scope != "" {
			outReq.Header.Set("X-ZTNA-Scope", claims.Scope)
		}

		proxy.ServeHTTP(writer, outReq)
	})
}

func extractBearerToken(header string) string {
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}
