package decision

import (
	"encoding/json"
	"os"
	"sync"
	"testing"
	"time"
)

// rec writes to an isolated temp dir so tests never touch the user's real
// ~/.pentestswarm/decision-usage.jsonl.
func rec(t *testing.T) *Recorder {
	t.Helper()
	return NewRecorder(t.TempDir())
}

func usageAt(ts time.Time, ok bool) Usage {
	return Usage{
		Provider: "laya", Model: "laya", Offline: true,
		Questions: 4, InputTokens: 100, OutputTokens: 40,
		LatencyMS: 50, OK: ok, Ts: ts,
	}
}

// Record must persist every record as a JSONL line and serve it back through
// Query/Recent, merged with the in-memory ring without duplication.
func TestRecordPersistsAndQueries(t *testing.T) {
	r := rec(t)
	now := time.Now()
	r.Record(usageAt(now, true))
	r.Record(usageAt(now.Add(time.Minute), false))

	// File got two lines.
	if n := countLines(t, r.Path()); n != 2 {
		t.Fatalf("expected 2 jsonl lines, got %d", n)
	}

	sum := r.Query("hour")
	if sum.Requests != 2 || sum.Errors != 1 {
		t.Fatalf("summary = %+v, want 2 requests / 1 error", sum)
	}
	if sum.InputTokens != 200 || sum.OutputTokens != 80 {
		t.Fatalf("token sums wrong: %+v", sum)
	}
	if sum.Questions != 8 {
		t.Fatalf("questions sum wrong: %+v", sum)
	}
	if len(sum.Buckets) != 1 || sum.Buckets[0].Requests != 2 {
		t.Fatalf("hour buckets wrong: %+v", sum.Buckets)
	}

	got := r.Recent(10)
	if len(got) != 2 || got[0].OK { // newest first → the failed one
		t.Fatalf("Recent order wrong: %+v", got)
	}
}

func countLines(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	n := 0
	for _, l := range jsonLines(b) {
		if l != "" {
			n++
		}
	}
	return n
}

// jsonLines splits a JSONL payload into non-empty lines.
func jsonLines(b []byte) []string {
	var out []string
	start := 0
	for i, c := range b {
		if c == '\n' {
			if i > start {
				out = append(out, string(b[start:i]))
			}
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, string(b[start:]))
	}
	return out
}

// Rebuilding a recorder over the same dir must see the on-disk history —
// that's how hourly/weekly/monthly views outlive the process.
func TestHistoryLoadsFromDisk(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().Add(-72 * time.Hour) // 3 days ago

	r1 := NewRecorder(dir)
	r1.Record(usageAt(old, true))
	r2 := NewRecorder(dir) // fresh process (empty ring)
	sum := r2.Query("day")
	if sum.Requests != 1 {
		t.Fatalf("history not loaded from disk: %+v", sum)
	}
	if len(sum.Buckets) != 1 || sum.Buckets[0].Label == "" {
		t.Fatalf("bucket label missing: %+v", sum.Buckets)
	}
}

// The identity of the newest SUCCESSFUL call is what the summary reports as
// "the model in use" — so the dashboard can say jev vs laya explicitly.
func TestQueryPrefersNewestSuccessfulIdentity(t *testing.T) {
	r := rec(t)
	now := time.Now()
	j := usageAt(now, true)
	j.Provider, j.Model, j.Offline = "jev", "jev-latest", false
	r.Record(j)
	l := usageAt(now.Add(time.Minute), false) // failed laya call afterwards
	r.Record(l)

	sum := r.Query("hour")
	if sum.Provider != "jev" || sum.Model != "jev-latest" || sum.Offline {
		t.Fatalf("identity = %s/%s offline=%v, want jev/jev-latest offline=false", sum.Provider, sum.Model, sum.Offline)
	}
}

// Every supported bucket slices correctly, week snapping to Monday.
func TestBucketSlices(t *testing.T) {
	r := rec(t)
	// Wednesday of one week + Monday of the next.
	wed := time.Date(2026, 3, 4, 10, 0, 0, 0, time.UTC) // Wed
	mon := time.Date(2026, 3, 9, 8, 0, 0, 0, time.UTC)  // Mon next week
	r.Record(usageAt(wed, true))
	r.Record(usageAt(mon, true))

	if sum := r.Query("hour"); len(sum.Buckets) != 2 {
		t.Fatalf("hour buckets = %d, want 2", len(sum.Buckets))
	}
	if sum := r.Query("day"); len(sum.Buckets) != 2 {
		t.Fatalf("day buckets = %d, want 2", len(sum.Buckets))
	}
	if sum := r.Query("week"); len(sum.Buckets) != 2 {
		t.Fatalf("week buckets = %d, want 2", len(sum.Buckets))
	}
	if sum := r.Query("month"); len(sum.Buckets) != 1 {
		t.Fatalf("month buckets = %d, want 1", len(sum.Buckets))
	}
	// Week floor must be a Monday 00:00.
	sum := r.Query("week")
	for _, b := range sum.Buckets {
		if b.Ts.Weekday() != time.Monday {
			t.Fatalf("week floor = %s, want Monday", b.Ts.Weekday())
		}
	}
	// Unknown bucket falls back to hour behavior (2 distinct hours here).
	if sum := r.Query("nonsense"); len(sum.Buckets) != 2 {
		t.Errorf("unknown bucket should fall back to hour (2 buckets), got %d", len(sum.Buckets))
	}
}

// Subscribers get every record; canceling stops the flow.
func TestSubscribeFanOut(t *testing.T) {
	r := rec(t)
	ch, cancel := r.Subscribe()
	defer cancel()
	r.Record(usageAt(time.Now(), true))
	select {
	case u := <-ch:
		if u.Questions != 4 {
			t.Fatalf("got %+v", u)
		}
	case <-time.After(time.Second):
		t.Fatal("no usage event received")
	}
	cancel()
	r.Record(usageAt(time.Now(), true))
	select {
	case u := <-ch:
		t.Fatalf("received after cancel: %+v", u)
	default:
	}
}

// Concurrent Record calls must not race or corrupt the store.
func TestConcurrentRecords(t *testing.T) {
	r := rec(t)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.Record(usageAt(time.Now(), true))
		}()
	}
	wg.Wait()
	sum := r.Query("hour")
	if sum.Requests != 16 {
		t.Fatalf("requests = %d, want 16", sum.Requests)
	}
}

// Store lines must be valid JSON with the documented field names (the usage
// page and any operator scripts depend on them).
func TestStoreJSONShape(t *testing.T) {
	r := rec(t)
	r.Record(usageAt(time.Now(), true))
	var u Usage
	line := jsonLines(mustRead(t, r.Path()))[0]
	if err := json.Unmarshal([]byte(line), &u); err != nil {
		t.Fatalf("store line is not valid json: %v", err)
	}
	if u.Provider != "laya" || u.InputTokens != 100 || u.OutputTokens != 40 {
		t.Fatalf("json fields lost: %+v", u)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEstimateTokens(t *testing.T) {
	if EstimateTokens(0) != 0 || EstimateTokens(-5) != 0 {
		t.Fatal("empty text should cost nothing")
	}
	if EstimateTokens(4) != 1 || EstimateTokens(3) != 1 {
		t.Fatal("short text floors at 1 token")
	}
	if EstimateTokens(400) != 100 {
		t.Fatal("chars/4 heuristic broken")
	}
}

func TestHumanTokens(t *testing.T) {
	cases := map[int64]string{0: "0", 999: "999", 1000: "1.0K", 1500: "1.5K", 2_500_000: "2.5M"}
	for in, want := range cases {
		if got := HumanTokens(in); got != want {
			t.Fatalf("HumanTokens(%d) = %q, want %q", in, got, want)
		}
	}
}

// --- full-trace audit trail ---

// auditAt builds a small full-trace record for tests.
func auditAt(ts time.Time, ok bool) SysOneAudit {
	p := 0.87
	return SysOneAudit{
		Provider: "laya", Model: "laya", Backend: "llamacpp", Route: "native",
		Endpoint: "http://localhost:8080/v1/systemone", State: "Target: crapi",
		Questions: []SysOneAuditQuestion{
			{ID: "real", Type: "noul", Instructions: "is it exploitable?", Criteria: &SysOneAuditCriteria{True: "yes", False: "no"}, Noul: &p},
		},
		OK: ok, LatencyMS: 12, Ts: ts,
		InputTokens: 40, OutputTokens: 8,
	}
}

// Audit persists one JSON line per call into decision-audit.jsonl, keeps the
// trail in order, and pairs questions with their answered probabilities.
func TestAuditPersistsAndReads(t *testing.T) {
	r := rec(t)
	r.Audit(auditAt(time.Now().Add(-time.Minute), true))
	r.Audit(auditAt(time.Now(), false))

	if n := countLines(t, r.AuditPath()); n != 2 {
		t.Fatalf("expected 2 audit lines, got %d", n)
	}
	trail := r.AuditTrail(0, 0)
	if len(trail) != 2 || trail[0].Seq != 2 || trail[1].Seq != 1 {
		t.Fatalf("trail order wrong: seqs %d,%d (want 2,1)", trail[0].Seq, trail[1].Seq)
	}
	if trail[0].OK {
		t.Fatal("newest audit should be the failed call")
	}
	// The full trace round-trips: what went in and what came out.
	a := trail[1]
	if a.State != "Target: crapi" || a.Route != "native" || a.Endpoint == "" {
		t.Fatalf("state/route/endpoint lost: %+v", a)
	}
	if len(a.Questions) != 1 || a.Questions[0].Noul == nil || *a.Questions[0].Noul != 0.87 || a.Questions[0].Criteria == nil {
		t.Fatalf("Q&A lost: %+v", a.Questions)
	}
}

// AuditTrail paging: limit + the before-cursor the /laya page uses for
// "show older".
func TestAuditTrailPaging(t *testing.T) {
	r := rec(t)
	for i := 0; i < 5; i++ {
		r.Audit(auditAt(time.Now().Add(time.Duration(i)*time.Second), true))
	}
	if got := r.AuditTrail(2, 0); len(got) != 2 || got[0].Seq != 5 {
		t.Fatalf("limit=2 newest = %+v, want seq 5,4", got)
	}
	if got := r.AuditTrail(2, 3); len(got) != 2 || got[0].Seq != 2 || got[1].Seq != 1 {
		t.Fatalf("before=3 page = seqs %d,%d, want 2,1", got[0].Seq, got[1].Seq)
	}
}

// A fresh recorder over the same dir continues the trail's sequence instead
// of colliding with the old history, and the page reads the full history.
func TestAuditSeqContinuesAcrossRecorderLives(t *testing.T) {
	dir := t.TempDir()
	r1 := NewRecorder(dir)
	for i := 0; i < 3; i++ {
		r1.Audit(auditAt(time.Now(), true))
	}
	r2 := NewRecorder(dir) // fresh "process"
	r2.Audit(auditAt(time.Now(), true))
	got := r2.AuditTrail(10, 0)
	if len(got) != 4 || got[0].Seq != 4 || got[3].Seq != 1 {
		t.Fatalf("seq = %d..%d, want 4..1 continuing across restarts", got[0].Seq, got[3].Seq)
	}
}
