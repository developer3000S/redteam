package httpapi

import (
	"net/http"
	"strings"
)

// Option configures Mount. Options are additive and order-independent.
type Option func(*mountOptions)

type mountOptions struct {
	corsOrigins []string
}

// WithCORS enables CORS for the given allowed origins so a browser UI on another
// origin can call the read-only API. Pass "*" to allow any origin. With no
// origins (or when the option is not used) no CORS headers are emitted.
func WithCORS(origins ...string) Option {
	return func(o *mountOptions) {
		for _, origin := range origins {
			if s := strings.TrimSpace(origin); s != "" {
				o.corsOrigins = append(o.corsOrigins, s)
			}
		}
	}
}

// CORSMiddleware adds CORS response headers for allowed origins and answers
// preflight OPTIONS requests with 204. The API is read-only, so only GET (and
// OPTIONS) are advertised. An origin not in the allow-list gets no CORS headers
// (the browser then blocks the cross-origin read), i.e. it fails closed.
func CORSMiddleware(allowed []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if allow := matchOrigin(allowed, r.Header.Get("Origin")); allow != "" {
			w.Header().Set("Access-Control-Allow-Origin", allow)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// matchOrigin returns the value for Access-Control-Allow-Origin: "*" when a
// wildcard is configured, the echoed origin when it is explicitly allowed, or ""
// when it is not allowed.
func matchOrigin(allowed []string, origin string) string {
	if origin == "" {
		return ""
	}
	for _, a := range allowed {
		if a == "*" {
			return "*"
		}
		if strings.EqualFold(a, origin) {
			return origin
		}
	}
	return ""
}
