package httpapi

import (
	"net/http"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

// getReport handles GET /api/v1/campaigns/{id}/report — the full stored report.
// 400 on a bad UUID, 404 when no report is stored for the campaign.
func (h *Handler) getReport(w http.ResponseWriter, r *http.Request) {
	rep, ok := h.loadReport(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// loadReport parses the {id} path value and loads the campaign's report,
// handling the error responses (400 bad UUID, 404 no report). It returns ok=false
// when it has already written a response. It is the shared entry point for every
// endpoint that reads the report's findings.
func (h *Handler) loadReport(w http.ResponseWriter, r *http.Request) (*pipeline.PentestReport, bool) {
	id, ok := parseID(w, r)
	if !ok {
		return nil, false
	}
	rep, err := h.store.GetReport(r.Context(), id)
	if writeStoreError(w, err) {
		return nil, false
	}
	return rep, true
}
