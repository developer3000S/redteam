package httpapi

import (
	"net/http"
	"strings"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

// getGrouped handles GET /api/v1/campaigns/{id}/grouped?by=owasp|host — the
// report's findings grouped by OWASP category (default) or affected host. 400 on
// bad UUID or an unknown ?by value, 404 when no report is stored.
func (h *Handler) getGrouped(w http.ResponseWriter, r *http.Request) {
	rep, ok := h.loadReport(w, r)
	if !ok {
		return
	}

	by := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("by")))
	if by == "" {
		by = "owasp"
	}

	var groups map[string][]pipeline.ReportFinding
	switch by {
	case "owasp":
		groups = pipeline.GroupByOWASP(rep.Findings)
	case "host":
		groups = pipeline.GroupByHost(rep.Findings)
	default:
		writeError(w, http.StatusBadRequest, "invalid by parameter (want owasp or host)")
		return
	}

	counts := make(map[string]int, len(groups))
	for k, v := range groups {
		counts[k] = len(v)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"by":           by,
		"groups":       groups,
		"group_counts": counts,
	})
}
