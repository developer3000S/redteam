package oracle

import "testing"

func TestHostOf(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"absolute url", "http://evil.com/callback", "evil.com"},
		{"scheme relative", "//evil.com/callback", "evil.com"},
		{"with port", "https://a.b.c:8443/p", "a.b.c"},
		{"bare host has no scheme", "evil.com", ""},
		{"empty", "", ""},
		{"whitespace trimmed", "  http://evil.com  ", "evil.com"},
		{"unparseable", "http://[", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := hostOf(c.in); got != c.want {
				t.Errorf("hostOf(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestLocationPointsAt(t *testing.T) {
	cases := []struct {
		name string
		loc  string
		host string
		want bool
	}{
		{"absolute to attacker host", "http://evil.com/cb", "evil.com", true},
		{"scheme relative to attacker host", "//evil.com/cb", "evil.com", true},
		{"case insensitive host", "http://EVIL.com", "evil.com", true},
		{"relative path is not a redirect off-site", "/local/path", "evil.com", false},
		{"different host", "http://safe.com", "evil.com", false},
		{"empty location", "", "evil.com", false},
		{"empty host", "http://evil.com", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := locationPointsAt(c.loc, c.host); got != c.want {
				t.Errorf("locationPointsAt(%q, %q) = %v, want %v", c.loc, c.host, got, c.want)
			}
		})
	}
}
