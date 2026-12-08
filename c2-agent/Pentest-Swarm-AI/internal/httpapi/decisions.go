package httpapi

import (
	"net/http"
	"strings"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/decisionlog"
)

// getDecisions handles GET /api/v1/campaigns/{id}/decisions — the persisted
// decision log for a campaign, most-recent-first. Supports ?limit=N and
// ?agent=<name> (exact, case-insensitive) to filter to one agent. 400 on a bad
// UUID. An unknown campaign simply has no decisions (empty 200).
func (h *Handler) getDecisions(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	limit, ok := intParam(w, r, "limit", 0)
	if !ok {
		return
	}
	decisions, err := h.store.ListDecisions(r.Context(), id, limit)
	if writeStoreError(w, err) {
		return
	}
	if agent := strings.TrimSpace(r.URL.Query().Get("agent")); agent != "" {
		decisions = filterByAgent(decisions, agent)
	}
	if decisions == nil {
		decisions = []decisionlog.Decision{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"decisions": decisions,
		"count":     len(decisions),
	})
}

// getDecisionsSummary handles GET /api/v1/campaigns/{id}/decisions/summary — the
// swarm-explainability rollup (total decisions, per-agent counts, total token
// spend) via decisionlog.Summarize. 400 on a bad UUID; an unknown campaign
// yields a zero summary (200).
func (h *Handler) getDecisionsSummary(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	decisions, err := h.store.ListDecisions(r.Context(), id, 0)
	if writeStoreError(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, decisionlog.Summarize(decisions))
}

// getDecisionsCSV handles GET /api/v1/campaigns/{id}/decisions.csv — the
// campaign's decision log as a CSV download (decisionlog.DecisionsCSV). 400 on a
// bad UUID; an unknown campaign yields a header-only CSV (200). Errors still use
// the JSON envelope.
func (h *Handler) getDecisionsCSV(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	decisions, err := h.store.ListDecisions(r.Context(), id, 0)
	if writeStoreError(w, err) {
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="decisions.csv"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(decisionlog.DecisionsCSV(decisions)))
}

// filterByAgent keeps only decisions from the named agent (case-insensitive),
// preserving order.
func filterByAgent(decisions []decisionlog.Decision, agent string) []decisionlog.Decision {
	out := make([]decisionlog.Decision, 0, len(decisions))
	for _, d := range decisions {
		if strings.EqualFold(d.Agent, agent) {
			out = append(out, d)
		}
	}
	return out
}
