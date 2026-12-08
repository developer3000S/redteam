// Package httpapi is a read-only HTTP API over a store.CampaignStore — the
// backend the UI-V2 consumes. It only READS from the store (campaigns, reports,
// weaknesses) and composes the pure pipeline query toolkit (filter/search/page,
// summaries) for its responses. It never triggers scans, writes to the store, or
// touches the swarm/LLM engine, and it is wired into a server elsewhere.
package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

// Handler serves the read-only API over a CampaignStore.
type Handler struct {
	store store.CampaignStore
}

// NewHandler builds the API router over the given store. The returned
// http.Handler is safe to mount under any prefix by the caller.
func NewHandler(s store.CampaignStore) http.Handler {
	h := &Handler{store: s}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", h.health)
	mux.HandleFunc("GET /api/v1/version", h.version)
	mux.HandleFunc("GET /api/v1/campaigns", h.listCampaigns)
	mux.HandleFunc("GET /api/v1/campaigns/{id}", h.getCampaign)
	mux.HandleFunc("GET /api/v1/campaigns/{id}/report", h.getReport)
	mux.HandleFunc("GET /api/v1/campaigns/{id}/findings", h.getFindings)
	mux.HandleFunc("GET /api/v1/campaigns/{id}/weaknesses", h.getWeaknesses)
	mux.HandleFunc("GET /api/v1/campaigns/{id}/stats", h.getStats)
	mux.HandleFunc("GET /api/v1/campaigns/{id}/findings.csv", h.getFindingsCSV)
	mux.HandleFunc("GET /api/v1/campaigns/{id}/grouped", h.getGrouped)
	mux.HandleFunc("GET /api/v1/campaigns/{id}/decisions", h.getDecisions)
	mux.HandleFunc("GET /api/v1/campaigns/{id}/decisions/summary", h.getDecisionsSummary)
	mux.HandleFunc("GET /api/v1/campaigns/{id}/decisions.csv", h.getDecisionsCSV)
	return mux
}

// health is a liveness probe.
func (h *Handler) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// errorResponse is the consistent error envelope for every non-2xx response.
type errorResponse struct {
	Error string `json:"error"`
}

// writeJSON writes v as an indented JSON response with the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	// If encoding fails mid-stream the status is already sent; there is nothing
	// useful left to do but drop the error (the client will see a truncated body).
	_ = enc.Encode(v)
}

// writeError writes the error envelope with the given status.
func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorResponse{Error: msg})
}

// parseID extracts and validates a {id} path value as a UUID, writing a 400 and
// returning ok=false when it is malformed.
func parseID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	raw := r.PathValue("id")
	id, err := uuid.Parse(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid campaign id")
		return uuid.Nil, false
	}
	return id, true
}

// writeStoreError maps a store error to an HTTP response: 404 for ErrNotFound,
// 500 otherwise. Returns true when it handled an error.
func writeStoreError(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not found")
		return true
	}
	writeError(w, http.StatusInternalServerError, "internal error")
	return true
}
