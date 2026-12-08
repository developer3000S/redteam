package verify

import "testing"

func TestClip(t *testing.T) {
	cases := []struct {
		name string
		in   string
		n    int
		want string
	}{
		{"shorter than limit", "abc", 10, "abc"},
		{"equal to limit", "abcde", 5, "abcde"},
		{"truncated", "abcdef", 3, "abc"},
		{"zero limit", "abc", 0, ""},
		{"empty input", "", 4, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := clip(c.in, c.n); got != c.want {
				t.Errorf("clip(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
			}
		})
	}
}
