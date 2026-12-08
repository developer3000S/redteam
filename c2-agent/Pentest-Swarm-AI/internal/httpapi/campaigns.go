package httpapi

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

// listCampaigns handles GET /api/v1/campaigns?limit=N — campaign summaries,
// most-recent-first. limit <= 0 (or omitted) means no limit.
func (h *Handler) listCampaigns(w http.ResponseWriter, r *http.Request) {
	limit, ok := intParam(w, r, "limit", 0)
	if !ok {
		return
	}
	summaries, err := h.store.ListCampaigns(r.Context(), limit)
	if writeStoreError(w, err) {
		return
	}
	if summaries == nil {
		summaries = []store.CampaignSummary{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"campaigns": summaries,
		"count":     len(summaries),
	})
}

// getCampaign handles GET /api/v1/campaigns/{id} — one campaign plus a light
// summary (finding count from its stored report, 0 when none). 400 on a bad
// UUID, 404 when the campaign is unknown.
func (h *Handler) getCampaign(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	c, err := h.store.GetCampaign(r.Context(), id)
	if writeStoreError(w, err) {
		return
	}

	findingCount := 0
	if rep, err := h.store.GetReport(r.Context(), id); err == nil {
		findingCount = len(rep.Findings)
	}
	// A report-fetch error other than ErrNotFound is non-fatal here: the
	// campaign itself exists, so we still return it with a zero count.

	writeJSON(w, http.StatusOK, map[string]any{
		"campaign": c,
		"summary": map[string]any{
			"finding_count": findingCount,
		},
	})
}

// intParam parses an optional non-negative integer query parameter. A missing or
// empty value yields def; a malformed value writes a 400 and returns ok=false.
func intParam(w http.ResponseWriter, r *http.Request, name string, def int) (int, bool) {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return def, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid "+name+" parameter")
		return 0, false
	}
	return n, true
}
