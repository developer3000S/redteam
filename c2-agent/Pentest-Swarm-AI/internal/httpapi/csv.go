package httpapi

import (
	"net/http"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

// getFindingsCSV handles GET /api/v1/campaigns/{id}/findings.csv — the report's
// findings as a CSV download (pipeline.FindingsCSV). 400 on bad UUID, 404 when
// no report is stored. Errors still use the JSON envelope; only the success body
// is CSV.
func (h *Handler) getFindingsCSV(w http.ResponseWriter, r *http.Request) {
	rep, ok := h.loadReport(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="findings.csv"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(pipeline.FindingsCSV(rep.Findings)))
}
