package bugbounty

import (
	"testing"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
)

func TestDuplicateDetectorCheck(t *testing.T) {
	tests := []struct {
		name          string
		finding       pipeline.ClassifiedFinding
		submissions   []Submission
		wantDuplicate bool
		wantReason    string
		wantMatchID   string
	}{
		{
			name: "CVE id present in an existing title is a high-confidence duplicate",
			finding: pipeline.ClassifiedFinding{
				Title:  "Some issue",
				CVEIDs: []string{"CVE-2024-1234"},
				Target: "https://acme.com",
			},
			submissions: []Submission{
				{ID: "s1", Title: "RCE via cve-2024-1234 in uploader"},
			},
			wantDuplicate: true,
			wantReason:    "Same CVE ID: CVE-2024-1234",
			wantMatchID:   "s1",
		},
		{
			name: "near-identical title is flagged by word overlap",
			finding: pipeline.ClassifiedFinding{
				Title:  "SQL Injection in login endpoint allows data exfiltration",
				Target: "https://acme.com",
			},
			submissions: []Submission{
				{ID: "s2", Title: "SQL Injection in login endpoint allows data exfiltration today"},
			},
			wantDuplicate: true,
			wantReason:    "High title similarity",
			wantMatchID:   "s2",
		},
		{
			name: "same vuln type on same target is a duplicate",
			finding: pipeline.ClassifiedFinding{
				Title:          "Reflected issue",
				AttackCategory: "xss",
				Target:         "https://shop.acme.com/cart",
			},
			submissions: []Submission{
				{ID: "s3", Title: "Stored xss found on shop.acme.com dashboard"},
			},
			wantDuplicate: true,
			wantReason:    "Same vuln type on same target",
			wantMatchID:   "s3",
		},
		{
			name: "unrelated finding is not a duplicate",
			finding: pipeline.ClassifiedFinding{
				Title:          "CSRF on settings",
				AttackCategory: "csrf",
				Target:         "https://acme.com",
			},
			submissions: []Submission{
				{ID: "s4", Title: "SQL Injection on example.org"},
			},
			wantDuplicate: false,
		},
		{
			name: "no submissions means no duplicate",
			finding: pipeline.ClassifiedFinding{
				Title:  "Anything",
				CVEIDs: []string{"CVE-2024-0001"},
			},
			submissions:   nil,
			wantDuplicate: false,
		},
	}

	d := NewDuplicateDetector()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := d.Check(tt.finding, tt.submissions)
			if got.IsDuplicate != tt.wantDuplicate {
				t.Fatalf("IsDuplicate = %v, want %v (result: %+v)", got.IsDuplicate, tt.wantDuplicate, got)
			}
			if !tt.wantDuplicate {
				if got.MatchedSub != nil {
					t.Fatalf("non-duplicate should not carry a matched submission: %+v", got.MatchedSub)
				}
				return
			}
			if got.Reason != tt.wantReason {
				t.Fatalf("Reason = %q, want %q", got.Reason, tt.wantReason)
			}
			if got.MatchedSub == nil || got.MatchedSub.ID != tt.wantMatchID {
				t.Fatalf("MatchedSub = %+v, want ID %q", got.MatchedSub, tt.wantMatchID)
			}
			if got.Confidence <= 0 || got.Confidence > 1 {
				t.Fatalf("Confidence out of (0,1]: %v", got.Confidence)
			}
		})
	}
}

// TestDuplicateDetectorCheckMatchesFirst ensures the first matching submission
// wins, so MatchedSub points at a stable, expected entry.
func TestDuplicateDetectorCheckMatchesFirst(t *testing.T) {
	d := NewDuplicateDetector()
	finding := pipeline.ClassifiedFinding{Title: "x", CVEIDs: []string{"CVE-2024-1111"}}
	subs := []Submission{
		{ID: "first", Title: "cve-2024-1111 here"},
		{ID: "second", Title: "cve-2024-1111 also here"},
	}
	got := d.Check(finding, subs)
	if !got.IsDuplicate || got.MatchedSub == nil || got.MatchedSub.ID != "first" {
		t.Fatalf("expected first match, got %+v", got)
	}
}

func TestDuplicateDetectorBatchCheck(t *testing.T) {
	d := NewDuplicateDetector()
	dupID := uuid.New()
	cleanID := uuid.New()
	findings := []pipeline.ClassifiedFinding{
		{ID: dupID, Title: "dup", CVEIDs: []string{"CVE-2024-2222"}},
		{ID: cleanID, Title: "totally unique finding title", AttackCategory: "ssrf", Target: "https://acme.com"},
	}
	subs := []Submission{{ID: "s", Title: "report about CVE-2024-2222"}}

	results := d.BatchCheck(findings, subs)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	if !results[dupID.String()].IsDuplicate {
		t.Errorf("duplicate finding not flagged: %+v", results[dupID.String()])
	}
	if results[cleanID.String()].IsDuplicate {
		t.Errorf("clean finding wrongly flagged: %+v", results[cleanID.String()])
	}
}

func TestWordOverlap(t *testing.T) {
	tests := []struct {
		name string
		a, b string
		want float64
	}{
		{name: "identical", a: "foo bar baz", b: "foo bar baz", want: 1.0},
		{name: "disjoint", a: "foo bar", b: "baz qux", want: 0.0},
		{name: "empty a", a: "", b: "foo", want: 0.0},
		{name: "empty b", a: "foo", b: "", want: 0.0},
		{name: "case-insensitive half overlap", a: "Foo Bar", b: "foo baz", want: 0.5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := wordOverlap(tt.a, tt.b); got != tt.want {
				t.Fatalf("wordOverlap(%q, %q) = %v, want %v", tt.a, tt.b, got, tt.want)
			}
		})
	}
}

func TestExtractDomain(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"https://acme.com/path", "acme.com"},
		{"http://acme.com", "acme.com"},
		{"acme.com/a/b", "acme.com"},
		{"acme.com", "acme.com"},
	}
	for _, tt := range tests {
		if got := extractDomain(tt.in); got != tt.want {
			t.Errorf("extractDomain(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
