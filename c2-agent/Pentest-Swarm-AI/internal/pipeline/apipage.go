package pipeline

import "strings"

// FindingsPage is the paginated envelope a findings API endpoint returns: the
// page's items plus the metadata a client needs to render pagination.
type FindingsPage struct {
	Items []ReportFinding `json:"items"`
	Page  int             `json:"page"`
	Size  int             `json:"size"`
	Total int             `json:"total"` // matches after filtering, before paging
	Pages int             `json:"pages"`
}

// BuildFindingsPage applies a filter, sorts most-severe-first, and returns the
// requested page with pagination metadata — the canonical "GET /findings"
// response. It does not mutate the input (sorting runs on a copy).
func BuildFindingsPage(findings []ReportFinding, filter FindingFilter, page, size int) FindingsPage {
	matched := FilterFindings(findings, filter)
	sorted := make([]ReportFinding, len(matched))
	copy(sorted, matched)
	SortFindingsBySeverity(sorted)
	items := Paginate(sorted, page, size)
	if items == nil {
		items = []ReportFinding{}
	}
	if page < 1 {
		page = 1
	}
	return FindingsPage{
		Items: items,
		Page:  page,
		Size:  size,
		Total: len(matched),
		Pages: PageCount(len(matched), size),
	}
}

// SearchFindings returns findings whose title, description, or affected
// components contain the query (case-insensitive). An empty query matches all.
func SearchFindings(findings []ReportFinding, query string) []ReportFinding {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return findings
	}
	out := make([]ReportFinding, 0, len(findings))
	for _, f := range findings {
		if strings.Contains(strings.ToLower(f.Title), q) ||
			strings.Contains(strings.ToLower(f.Description), q) ||
			componentsContain(f.AffectedComponents, q) {
			out = append(out, f)
		}
	}
	return out
}

func componentsContain(components []string, q string) bool {
	for _, c := range components {
		if strings.Contains(strings.ToLower(c), q) {
			return true
		}
	}
	return false
}
