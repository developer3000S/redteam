package scope

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	apperrors "github.com/Armur-Ai/Pentest-Swarm-AI/internal/errors"
)

// ScopeDefinition defines what targets are allowed.
type ScopeDefinition struct {
	AllowedCIDRs   []string `json:"allowed_cidrs"   yaml:"allowed_cidrs"`
	AllowedDomains []string `json:"allowed_domains" yaml:"allowed_domains"`
	AllowedPorts   []int    `json:"allowed_ports"   yaml:"allowed_ports,omitempty"` // empty means all ports allowed
	ExcludedCIDRs  []string `json:"excluded_cidrs"  yaml:"excluded_cidrs,omitempty"`
}

// Validate checks whether a target (IP, domain, or URL) is within scope.
// Returns nil if in scope, ErrScopeViolation if not.
func Validate(target string, scope ScopeDefinition) error {
	if len(scope.AllowedCIDRs) == 0 && len(scope.AllowedDomains) == 0 {
		return &apperrors.ScopeViolationError{
			Target: target,
			Scope:  "<empty>",
			Detail: "scope has no allowed CIDRs or domains defined",
		}
	}

	host, port := hostAndPort(target)
	if err := validateHost(host, scope); err != nil {
		return err
	}
	return validatePort(port, target, scope)
}

// hostAndPort extracts the host and (best-effort) port from a target that may
// be a URL, a host:port, or a bare host/IP. port is "" when it can't be known.
func hostAndPort(target string) (host, port string) {
	if strings.Contains(target, "://") {
		if parsed, err := url.Parse(target); err == nil && parsed.Hostname() != "" {
			port = parsed.Port()
			if port == "" {
				switch parsed.Scheme {
				case "https", "wss":
					port = "443"
				case "http", "ws":
					port = "80"
				}
			}
			return parsed.Hostname(), port
		}
	}
	// A schemeless target can still carry a path and a query
	// ("example.com:8443/admin/index.php?id=2"). net.SplitHostPort only accepts
	// host[:port], so drop everything from the first "/" or "?" and keep only
	// host[:port] (scheme URLs were already handled above). Without this, the
	// whole "host/path" is read as a host and every active tool is falsely
	// blocked as out of scope.
	if i := strings.IndexAny(target, "/?"); i >= 0 {
		target = target[:i]
	}
	if h, p, err := net.SplitHostPort(target); err == nil {
		return h, p
	}
	return target, ""
}

// validatePort enforces scope.AllowedPorts. Empty AllowedPorts means all ports
// are allowed; an unknown port (bare host) can't be enforced and passes.
func validatePort(port, target string, scope ScopeDefinition) error {
	if len(scope.AllowedPorts) == 0 || port == "" {
		return nil
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		return nil // un-parseable port — don't block on it
	}
	for _, p := range scope.AllowedPorts {
		if p == n {
			return nil
		}
	}
	return &apperrors.ScopeViolationError{
		Target: target,
		Scope:  fmt.Sprintf("ports %v", scope.AllowedPorts),
		Detail: fmt.Sprintf("port %d is not in the allowed-ports list", n),
	}
}

func validateHost(host string, scope ScopeDefinition) error {
	// Check if it's an IP
	ip := net.ParseIP(host)
	if ip != nil {
		return validateIP(ip, scope)
	}

	// It's a domain
	return validateDomain(host, scope)
}

func validateIP(ip net.IP, scope ScopeDefinition) error {
	// Check exclusions first
	for _, cidr := range scope.ExcludedCIDRs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if network.Contains(ip) {
			return &apperrors.ScopeViolationError{
				Target: ip.String(),
				Scope:  cidr,
				Detail: "IP is in excluded CIDR range",
			}
		}
	}

	// Check allowed CIDRs
	for _, cidr := range scope.AllowedCIDRs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if network.Contains(ip) {
			return nil // in scope
		}
	}

	// Check if IP resolves to an allowed domain — but we don't do reverse DNS
	// to avoid complexity. IP must be in an allowed CIDR.
	return &apperrors.ScopeViolationError{
		Target: ip.String(),
		Scope:  strings.Join(scope.AllowedCIDRs, ", "),
		Detail: "IP is not in any allowed CIDR range",
	}
}

func validateDomain(domain string, scope ScopeDefinition) error {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))

	for _, allowed := range scope.AllowedDomains {
		allowed = strings.ToLower(strings.TrimSuffix(allowed, "."))

		// Exact match
		if domain == allowed {
			return nil
		}

		// Wildcard: *.example.com matches sub.example.com
		if strings.HasPrefix(allowed, "*.") {
			suffix := allowed[1:] // .example.com
			if strings.HasSuffix(domain, suffix) {
				return nil
			}
		}

		// Subdomain match: if allowed is "example.com", also allow "sub.example.com"
		if strings.HasSuffix(domain, "."+allowed) {
			return nil
		}
	}

	return &apperrors.ScopeViolationError{
		Target: domain,
		Scope:  strings.Join(scope.AllowedDomains, ", "),
		Detail: "domain is not in any allowed domain scope",
	}
}

// ipAndDomainPattern matches IPs and domain-like strings in command text.
var ipAndDomainPattern = regexp.MustCompile(
	`(?:` +
		// IPv4
		`\b(?:\d{1,3}\.){3}\d{1,3}\b` +
		`|` +
		// Domain names (simplified but effective)
		`\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b` +
		`)`,
)

// ValidateCommand extracts all IPs and domains from a command string and validates
// each against the scope. Returns ErrScopeViolation if any target is out of scope.
// This is called before every command execution — no exceptions.
func ValidateCommand(cmd string, scope ScopeDefinition) error {
	for _, loc := range ipAndDomainPattern.FindAllStringIndex(cmd, -1) {
		match := cmd[loc[0]:loc[1]]

		// Skip common non-target strings
		if isCommonNonTarget(match) {
			continue
		}

		// Skip the domain half of an email address (or URL userinfo): a match
		// immediately preceded by "@" is a payload value like the address in a
		// signup body — atk@example.com — not a host the command scans. The
		// actual request target (a tool's target arg, or httpreq's --url) is
		// validated on its own, so this only suppresses false positives on
		// data embedded in request bodies, never a real out-of-scope target.
		if loc[0] > 0 && cmd[loc[0]-1] == '@' {
			continue
		}

		// A match that sits inside a path is a file name, not a host:
		// "/admin/admin.php" otherwise reads as the domain "admin.php" and
		// blocks the step. The URL's own host is matched and validated
		// separately, so skipping the path drops no coverage.
		if isPathSegment(cmd, loc[0]) {
			continue
		}

		if err := Validate(match, scope); err != nil {
			return fmt.Errorf("command contains out-of-scope target: %w", err)
		}
	}

	return nil
}

// isPathSegment reports whether the match starting at start is a path segment
// of a URL or filesystem path rather than a host: it is preceded by a "/" that
// is not part of an authority ("scheme://host" or a protocol-relative "//host").
func isPathSegment(cmd string, start int) bool {
	if start < 2 || cmd[start-1] != '/' {
		return false
	}
	// "//host" — a protocol-relative URL, or the "//" closing a scheme.
	if cmd[start-2] == '/' {
		return false
	}
	// "scheme://host" — the authority separator, so this is the host.
	if start >= 3 && cmd[start-3] == ':' {
		return false
	}
	return true
}

// isCommonNonTarget filters out strings that look like domains/IPs but aren't targets.
func isCommonNonTarget(s string) bool {
	s = strings.ToLower(s)

	nonTargets := []string{
		"localhost",
		"127.0.0.1",
		"0.0.0.0",
		"github.com",
		"golang.org",
		"google.com",
		"api.github.com",
		"raw.githubusercontent.com",
		"huggingface.co",
	}

	for _, nt := range nonTargets {
		if s == nt {
			return true
		}
	}

	// Skip common file extensions that look like domains
	fileExtensions := []string{".yaml", ".yml", ".json", ".xml", ".txt", ".log", ".conf", ".cfg"}
	for _, ext := range fileExtensions {
		if strings.HasSuffix(s, ext) {
			return true
		}
	}

	return false
}
