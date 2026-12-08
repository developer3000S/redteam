package httpapi

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

// Mount returns the read-only API wrapped in basic request logging — a single
// composable http.Handler the UI/cmd layer can adopt as-is (it is not itself
// wired into any server here). A nil logger falls back to slog.Default().
// Options (e.g. WithCORS) layer additional middleware under the logging.
func Mount(s store.CampaignStore, logger *slog.Logger, opts ...Option) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	var o mountOptions
	for _, opt := range opts {
		opt(&o)
	}

	h := NewHandler(s)
	if len(o.corsOrigins) > 0 {
		h = CORSMiddleware(o.corsOrigins, h)
	}
	return LoggingMiddleware(logger, h)
}

// LoggingMiddleware logs one line per request (method, path, status, duration)
// after the inner handler runs, without altering the response.
func LoggingMiddleware(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		logger.Info("http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

// statusRecorder captures the response status code for logging while delegating
// everything else to the wrapped ResponseWriter.
type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.wroteHeader {
		r.status = code
		r.wroteHeader = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	// A Write without an explicit WriteHeader implies 200, which is already the
	// default; mark the header written so a later WriteHeader is ignored.
	r.wroteHeader = true
	return r.ResponseWriter.Write(b)
}
