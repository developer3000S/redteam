package pipeline

import (
	"net/netip"
	"net/url"
	"strings"
)

// Scope is an allow-list of targets a campaign is permitted to touch. It is
// built from entries of four shapes:
//
//   - exact host         "example.com"
//   - wildcard subdomain "*.example.com" (any subdomain, NOT the apex)
//   - CIDR               "10.0.0.0/8" or "2001:db8::/32"
//   - URL                "https://example.com/path" (reduced to its host)
//
// A bare IP ("10.0.0.5") is treated as a single-address range. InScope is the
// guard: it is FAIL-CLOSED — an empty scope denies everything, an unparseable
// target is denied, and any entry that cannot be understood at construction time
// is dropped (so a malformed allow rule never silently widens scope).
type Scope struct {
	exactHosts map[string]bool // lowercased hostnames
	wildcards  []string        // apex domains for "*.<apex>" rules, lowercased
	prefixes   []netip.Prefix  // CIDRs and bare-IP /32,/128 ranges
}

// NewScope builds a Scope from allow entries. Entries it cannot parse are
// silently dropped (fail-closed): a typo'd rule grants nothing rather than
// over-granting. The returned Scope is never nil.
func NewScope(entries ...string) *Scope {
	s := &Scope{exactHosts: map[string]bool{}}
	for _, raw := range entries {
		e := strings.TrimSpace(raw)
		if e == "" {
			continue
		}

		// CIDR?
		if strings.Contains(e, "/") && !strings.Contains(e, "://") {
			if p, err := netip.ParsePrefix(e); err == nil {
				s.prefixes = append(s.prefixes, p.Masked())
				continue
			}
			// A "/" that is not a valid CIDR is treated as junk -> dropped.
			continue
		}

		// URL?
		if strings.Contains(e, "://") {
			if u, err := url.Parse(e); err == nil && u.Hostname() != "" {
				s.addHost(u.Hostname())
			}
			continue
		}

		// Wildcard subdomain?
		if strings.HasPrefix(e, "*.") {
			apex := normalizeHost(e[len("*."):])
			if apex != "" {
				s.wildcards = append(s.wildcards, apex)
			}
			continue
		}

		s.addHost(e)
	}
	return s
}

// addHost records an exact host or a bare IP (as a full-length prefix).
func (s *Scope) addHost(h string) {
	h = stripPort(strings.TrimSpace(h))
	n := normalizeHost(h)
	if n == "" {
		return
	}
	if addr, err := netip.ParseAddr(n); err == nil {
		s.prefixes = append(s.prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		return
	}
	s.exactHosts[n] = true
}

// InScope reports whether target is permitted. target may be a bare host, an IP,
// a host:port, or a URL; it is reduced to its host before matching. Returns
// false (deny) for an empty scope, an empty/unparseable target, or any target
// that matches no rule.
func (s *Scope) InScope(target string) bool {
	host, ok := extractHost(target)
	if !ok {
		return false
	}

	// IP target: match against CIDR / bare-IP ranges.
	if addr, err := netip.ParseAddr(host); err == nil {
		for _, p := range s.prefixes {
			if p.Contains(addr) {
				return true
			}
		}
		// An IP can also be listed as an exact host string.
		return s.exactHosts[host]
	}

	// Hostname target: exact, then wildcard.
	if s.exactHosts[host] {
		return true
	}
	for _, apex := range s.wildcards {
		// "*.example.com" matches any subdomain but not the apex itself.
		if host != apex && strings.HasSuffix(host, "."+apex) {
			return true
		}
	}
	return false
}

// extractHost reduces a target (host, host:port, or URL) to a lowercased host,
// or reports ok=false when nothing usable remains.
func extractHost(target string) (string, bool) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", false
	}
	if strings.Contains(t, "://") {
		u, err := url.Parse(t)
		if err != nil || u.Hostname() == "" {
			return "", false
		}
		return normalizeHost(u.Hostname()), true
	}
	// Strip any path component on a scheme-less target.
	if i := strings.IndexByte(t, '/'); i >= 0 {
		t = t[:i]
	}
	t = stripPort(t)
	h := normalizeHost(t)
	if h == "" {
		return "", false
	}
	return h, true
}

// stripPort removes a trailing :port when present, leaving IPv6 literals and
// bare hosts intact.
func stripPort(h string) string {
	h = strings.TrimSpace(h)
	// Bracketed IPv6 with optional port: [::1] or [::1]:80.
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end >= 0 {
			return h[1:end]
		}
		return h
	}
	// Exactly one colon => host:port (an IPv6 literal has more than one).
	if strings.Count(h, ":") == 1 {
		if i := strings.IndexByte(h, ':'); i >= 0 {
			return h[:i]
		}
	}
	return h
}

// normalizeHost lowercases and strips a trailing FQDN dot.
func normalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}
