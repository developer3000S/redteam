package authz

import (
	"os"
	"path/filepath"
	"testing"
)

// Use a temp HOME so tests never touch a real ~/.pentestswarm.
func withTempHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	return dir
}

func TestAcceptRecordRoundTrip(t *testing.T) {
	withTempHome(t)
	if ok, _ := Accepted(); ok {
		t.Fatal("fresh home should not be accepted")
	}
	if _, err := Record("interactive"); err != nil {
		t.Fatalf("Record: %v", err)
	}
	ok, a := Accepted()
	if !ok {
		t.Fatal("after Record, should be accepted")
	}
	if a.TermsVersion != TermsVersion || a.Method != "interactive" {
		t.Errorf("bad receipt: %+v", a)
	}
}

// An acceptance for an older terms version must NOT count — operator re-affirms.
func TestStaleTermsVersionNotAccepted(t *testing.T) {
	home := withTempHome(t)
	if _, err := Record("flag"); err != nil {
		t.Fatal(err)
	}
	// Corrupt the stored version to simulate older terms.
	p := filepath.Join(home, ".pentestswarm", "authorization.json")
	_ = os.WriteFile(p, []byte(`{"accepted_at":"2020-01-01T00:00:00Z","terms_version":"OLD","method":"flag"}`), 0o600)
	if ok, _ := Accepted(); ok {
		t.Fatal("stale terms_version must not count as accepted")
	}
}

// LogRun appends a durable per-target authorization record.
func TestLogRunAppends(t *testing.T) {
	home := withTempHome(t)
	LogRun("https://a.example", "a.example", "interactive")
	LogRun("https://b.example", "b.example", "flag")
	b, err := os.ReadFile(filepath.Join(home, ".pentestswarm", "authorization.log"))
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	s := string(b)
	for _, want := range []string{"a.example", "b.example", "interactive", "flag"} {
		if !contains(s, want) {
			t.Errorf("log missing %q:\n%s", want, s)
		}
	}
}

func contains(s, sub string) bool { return len(s) >= len(sub) && (indexOf(s, sub) >= 0) }
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
