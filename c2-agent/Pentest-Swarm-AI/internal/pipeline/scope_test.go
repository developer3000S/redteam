package pipeline

import "testing"

func TestScopeExactHost(t *testing.T) {
	s := NewScope("example.com", "https://app.example.com/login")
	in := []string{"example.com", "EXAMPLE.COM", "example.com.", "example.com:8443", "https://example.com/x", "app.example.com"}
	for _, tg := range in {
		if !s.InScope(tg) {
			t.Errorf("InScope(%q) = false, want true", tg)
		}
	}
	out := []string{"other.com", "notexample.com", "sub.example.com"} // sub not allowed (no wildcard)
	for _, tg := range out {
		if s.InScope(tg) {
			t.Errorf("InScope(%q) = true, want false", tg)
		}
	}
}

func TestScopeWildcard(t *testing.T) {
	s := NewScope("*.example.com")
	in := []string{"a.example.com", "a.b.example.com", "https://deep.sub.example.com/path"}
	for _, tg := range in {
		if !s.InScope(tg) {
			t.Errorf("wildcard InScope(%q) = false, want true", tg)
		}
	}
	out := []string{
		"example.com",      // apex is NOT matched by *.example.com
		"notexample.com",   // suffix trick
		"evil-example.com", // no dot boundary
		"example.com.evil.com",
	}
	for _, tg := range out {
		if s.InScope(tg) {
			t.Errorf("wildcard InScope(%q) = true, want false", tg)
		}
	}
}

func TestScopeCIDR(t *testing.T) {
	s := NewScope("10.0.0.0/8", "192.168.1.0/24", "2001:db8::/32")
	in := []string{"10.1.2.3", "10.255.255.255", "192.168.1.42", "http://10.0.0.5:8080/admin", "2001:db8::1"}
	for _, tg := range in {
		if !s.InScope(tg) {
			t.Errorf("CIDR InScope(%q) = false, want true", tg)
		}
	}
	out := []string{"11.0.0.1", "192.168.2.1", "127.0.0.1", "2001:dead::1"}
	for _, tg := range out {
		if s.InScope(tg) {
			t.Errorf("CIDR InScope(%q) = true, want false", tg)
		}
	}
}

func TestScopeBareIP(t *testing.T) {
	s := NewScope("203.0.113.7")
	if !s.InScope("203.0.113.7") || !s.InScope("http://203.0.113.7:80/") {
		t.Error("bare IP entry should match that address")
	}
	if s.InScope("203.0.113.8") {
		t.Error("bare IP entry must not match a different address")
	}
}

func TestScopeEmptyDeniesAll(t *testing.T) {
	s := NewScope()
	for _, tg := range []string{"example.com", "10.0.0.1", "https://example.com", ""} {
		if s.InScope(tg) {
			t.Errorf("empty scope must deny %q (fail-closed)", tg)
		}
	}
	// A scope built only from junk entries is also empty / deny-all.
	j := NewScope("", "   ", "not a valid//cidr", "*.")
	if j.InScope("anything.com") {
		t.Error("junk-only scope must deny all")
	}
}

func TestScopeBadTargetDenied(t *testing.T) {
	s := NewScope("example.com")
	for _, tg := range []string{"", "   ", "://", "http://"} {
		if s.InScope(tg) {
			t.Errorf("unparseable target %q must be denied", tg)
		}
	}
}

func TestScopeMixed(t *testing.T) {
	s := NewScope("api.example.com", "*.staging.example.com", "10.0.0.0/16")
	if !s.InScope("api.example.com:443") {
		t.Error("exact host with port should match")
	}
	if !s.InScope("x.staging.example.com") {
		t.Error("wildcard should match staging subdomain")
	}
	if s.InScope("api.other.com") || s.InScope("staging.example.com") {
		t.Error("out-of-scope hosts should be denied")
	}
	if !s.InScope("10.0.5.5") || s.InScope("10.1.0.1") {
		t.Error("CIDR membership wrong")
	}
}
