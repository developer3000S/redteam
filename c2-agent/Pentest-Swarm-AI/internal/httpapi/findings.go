package httpapi

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

// defaultPageSize is used when ?size= is omitted.
const defaultPageSize = 50

// getFindings handles GET /api/v1/campaigns/{id}/findings — the report's
// findings as a paginated pipeline.FindingsPage, driven by query params:
//
//	?min_severity= &verified= &cwe= &owasp= &host= &q= &page= &size=
//
// It applies the full-text search (q) first, then the structured filter +
// severity sort + pagination via pipeline.BuildFindingsPage.
func (h *Handler) getFindings(w http.ResponseWriter, r *http.Request) {
	rep, ok := h.loadReport(w, r)
	if !ok {
		return
	}

	verified, ok := boolParam(w, r, "verified")
	if !ok {
		return
	}
	page, ok := intParam(w, r, "page", 1)
	if !ok {
		return
	}
	size, ok := intParam(w, r, "size", defaultPageSize)
	if !ok {
		return
	}

	q := r.URL.Query()
	filter := pipeline.FindingFilter{
		MinSeverity:  pipeline.Severity(strings.TrimSpace(q.Get("min_severity"))),
		VerifiedOnly: verified,
		CWE:          strings.TrimSpace(q.Get("cwe")),
		OWASP:        strings.TrimSpace(q.Get("owasp")),
		Host:         strings.TrimSpace(q.Get("host")),
	}

	searched := pipeline.SearchFindings(rep.Findings, q.Get("q"))
	pageResult := pipeline.BuildFindingsPage(searched, filter, page, size)
	writeJSON(w, http.StatusOK, pageResult)
}

// boolParam parses an optional boolean query parameter. Missing/empty yields
// false; a malformed value writes a 400 and returns ok=false. Accepts the
// strconv.ParseBool set (true/false/1/0/t/f).
func boolParam(w http.ResponseWriter, r *http.Request, name string) (value, ok bool) {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return false, true
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid "+name+" parameter")
		return false, false
	}
	return v, true
}
