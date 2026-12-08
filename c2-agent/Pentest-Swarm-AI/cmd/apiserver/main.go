// Command apiserver is a standalone, READ-ONLY HTTP server over the campaign
// store — the backend the UI-V2 consumes. It opens a store, mounts the
// internal/httpapi handler (with request logging), and serves it with graceful
// shutdown. It never triggers scans and imports nothing from the swarm/LLM
// engine: it only reads campaigns, reports, weaknesses and decisions that some
// other process persisted.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/httpapi"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

// config holds the server's resolved settings.
type config struct {
	Addr   string
	DBPath string
	CORS   string // comma-separated allowed origins ("*" for any); empty = off
}

func main() {
	cfg := config{
		Addr:   envOr("PORT", ":8080", func(p string) string { return ":" + p }),
		DBPath: envOr("PENTEST_DB", "pentestswarm.db", nil),
	}
	flag.StringVar(&cfg.Addr, "addr", cfg.Addr, "address to listen on (host:port)")
	flag.StringVar(&cfg.DBPath, "db", cfg.DBPath, "path to the SQLite store")
	flag.StringVar(&cfg.CORS, "cors", envOr("PENTEST_CORS", "", nil), "comma-separated allowed CORS origins (\"*\" for any); empty disables CORS")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	err := run(ctx, cfg, logger)
	stop()
	if err != nil {
		logger.Error("apiserver failed", "error", err)
		os.Exit(1)
	}
}

// run opens the store, builds the server, and serves until ctx is canceled,
// then shuts down gracefully. It is the testable heart of main.
func run(ctx context.Context, cfg config, logger *slog.Logger) error {
	s, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	srv := newAPIServer(s, cfg.Addr, logger, corsOptions(cfg.CORS)...)

	errCh := make(chan error, 1)
	go func() {
		logger.Info("apiserver listening", "addr", cfg.Addr, "db", cfg.DBPath)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("apiserver shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

// newAPIServer wires the read-only API handler (with logging) into a configured
// *http.Server. Extracted so the wiring can be exercised in tests without
// binding a real port.
func newAPIServer(s store.CampaignStore, addr string, logger *slog.Logger, opts ...httpapi.Option) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           httpapi.Mount(s, logger, opts...),
		ReadHeaderTimeout: 10 * time.Second,
	}
}

// corsOptions turns the comma-separated --cors value into Mount options (none
// when empty).
func corsOptions(cors string) []httpapi.Option {
	origins := splitAndTrim(cors)
	if len(origins) == 0 {
		return nil
	}
	return []httpapi.Option{httpapi.WithCORS(origins...)}
}

// splitAndTrim splits a comma-separated list, dropping blank entries.
func splitAndTrim(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// envOr returns the environment value for key (optionally transformed), or def
// when unset/empty.
func envOr(key, def string, transform func(string) string) string {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	if transform != nil {
		return transform(v)
	}
	return v
}
