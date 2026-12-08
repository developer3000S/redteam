package httpapi

import (
	"net/http"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

// getStats handles GET /api/v1/campaigns/{id}/stats — aggregate counts for the
// report's findings (by severity / OWASP, verified vs unverified) plus the
// compact one-line summary. 400 on bad UUID, 404 when no report is stored.
func (h *Handler) getStats(w http.ResponseWriter, r *http.Request) {
	rep, ok := h.loadReport(w, r)
	if !ok {
		return
	}
	summary := pipeline.SummarizeFindings(rep.Findings)
	writeJSON(w, http.StatusOK, map[string]any{
		"summary":    summary,
		"stats_line": summary.StatsLine(),
	})
}
