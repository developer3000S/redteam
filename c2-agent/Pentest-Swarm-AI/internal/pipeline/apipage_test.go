package pipeline

import "testing"

func TestBuildFindingsPageFilterSortPaginate(t *testing.T) {
	fs := querySampleFindings() // SQLi(crit,verified,a.test), XSS(med,b.test), OpenRedirect(low,a.test)
	// Filter to host a.test (2), sorted severity-desc, page 1 size 1 => SQLi.
	pg := BuildFindingsPage(fs, FindingFilter{Host: "a.test"}, 1, 1)
	if pg.Total != 2 || pg.Pages != 2 || len(pg.Items) != 1 || pg.Items[0].Title != "SQLi" {
		t.Fatalf("page1 wrong: %+v", pg)
	}
	pg2 := BuildFindingsPage(fs, FindingFilter{Host: "a.test"}, 2, 1)
	if len(pg2.Items) != 1 || pg2.Items[0].Title != "Open redirect" {
		t.Fatalf("page2 wrong: %+v", pg2)
	}
}

func TestBuildFindingsPageEmptyItemsNotNil(t *testing.T) {
	pg := BuildFindingsPage(querySampleFindings(), FindingFilter{}, 99, 10)
	if pg.Items == nil {
		t.Fatal("Items must be a non-nil slice for JSON []")
	}
	if len(pg.Items) != 0 {
		t.Fatalf("out-of-range page should be empty, got %d", len(pg.Items))
	}
}

func TestSearchFindings(t *testing.T) {
	fs := querySampleFindings()
	if g := SearchFindings(fs, "sql"); len(g) != 1 || g[0].Title != "SQLi" {
		t.Errorf("title search wrong: %+v", g)
	}
	if g := SearchFindings(fs, "b.test"); len(g) != 1 || g[0].Title != "XSS" {
		t.Errorf("component search wrong: %+v", g)
	}
	if g := SearchFindings(fs, ""); len(g) != 3 {
		t.Errorf("empty query should match all")
	}
}
