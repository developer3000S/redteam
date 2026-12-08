package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
)

func TestSanitizeTargetDir(t *testing.T) {
	cases := map[string]string{
		"https://app.example.com/a": "app.example.com_a",
		"http://10.0.0.5:8080":      "10.0.0.5_8080",
		"example.com":               "example.com",
		"":                          "target",
	}
	for in, want := range cases {
		if got := sanitizeTargetDir(in); got != want {
			t.Errorf("sanitizeTargetDir(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolveTargetsList(t *testing.T) {
	// CSV form.
	cmd := &cobra.Command{}
	cmd.Flags().String("targets", "a.com, b.com ,, c.com", "")
	if got := resolveTargetsList(cmd); len(got) != 3 || got[0] != "a.com" || got[2] != "c.com" {
		t.Fatalf("csv parse = %v", got)
	}
	// File form (one per line, # comments ignored).
	f := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(f, []byte("# scope\nhttps://x.example\n\n  y.example  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd2 := &cobra.Command{}
	cmd2.Flags().String("targets", f, "")
	got := resolveTargetsList(cmd2)
	if len(got) != 2 || got[0] != "https://x.example" || got[1] != "y.example" {
		t.Fatalf("file parse = %v", got)
	}
}
