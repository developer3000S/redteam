package httpapi

import (
	"net/http"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/store"
)

// getWeaknesses handles GET /api/v1/campaigns/{id}/weaknesses — the tracked
// weakness lifecycle (open/closed, first/last seen) for a campaign,
// most-recently-seen first. 400 on a bad UUID. An unknown campaign simply has no
// weaknesses (empty list), which is a valid 200.
func (h *Handler) getWeaknesses(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(w, r)
	if !ok {
		return
	}
	weaknesses, err := h.store.ListWeaknesses(r.Context(), id)
	if writeStoreError(w, err) {
		return
	}
	if weaknesses == nil {
		weaknesses = []store.Weakness{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"weaknesses": weaknesses,
		"count":      len(weaknesses),
	})
}
