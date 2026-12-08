package pipeline

import (
	"strings"
)

// owaspByCWE maps a CWE id to its OWASP Top 10 2021 category. Only well-
// established mappings are included; an unlisted CWE returns "" (we would rather
// leave OWASP empty than mislabel it). Values follow the OWASP 2021 category
// names so they drop straight into ReportFinding.OWASP.
var owaspByCWE = map[string]string{
	// A01: Broken Access Control
	"CWE-22": "A01:2021 Broken Access Control", "CWE-285": "A01:2021 Broken Access Control",
	"CWE-639": "A01:2021 Broken Access Control", "CWE-862": "A01:2021 Broken Access Control",
	"CWE-863": "A01:2021 Broken Access Control", "CWE-352": "A01:2021 Broken Access Control",
	// A02: Cryptographic Failures
	"CWE-327": "A02:2021 Cryptographic Failures", "CWE-328": "A02:2021 Cryptographic Failures",
	"CWE-326": "A02:2021 Cryptographic Failures", "CWE-319": "A02:2021 Cryptographic Failures",
	"CWE-916": "A02:2021 Cryptographic Failures",
	// A03: Injection
	"CWE-89": "A03:2021 Injection", "CWE-78": "A03:2021 Injection", "CWE-79": "A03:2021 Injection",
	"CWE-94": "A03:2021 Injection", "CWE-95": "A03:2021 Injection", "CWE-77": "A03:2021 Injection",
	"CWE-90": "A03:2021 Injection", "CWE-91": "A03:2021 Injection", "CWE-917": "A03:2021 Injection",
	"CWE-1336": "A03:2021 Injection",
	// A05: Security Misconfiguration
	"CWE-16": "A05:2021 Security Misconfiguration", "CWE-611": "A05:2021 Security Misconfiguration",
	"CWE-614": "A05:2021 Security Misconfiguration", "CWE-1004": "A05:2021 Security Misconfiguration",
	"CWE-942": "A05:2021 Security Misconfiguration", "CWE-489": "A05:2021 Security Misconfiguration",
	"CWE-756": "A05:2021 Security Misconfiguration", "CWE-209": "A05:2021 Security Misconfiguration",
	// A07: Identification and Authentication Failures
	"CWE-287": "A07:2021 Identification and Authentication Failures",
	"CWE-384": "A07:2021 Identification and Authentication Failures",
	"CWE-620": "A07:2021 Identification and Authentication Failures",
	"CWE-307": "A07:2021 Identification and Authentication Failures",
	"CWE-798": "A07:2021 Identification and Authentication Failures",
	// A08: Software and Data Integrity Failures
	"CWE-502": "A08:2021 Software and Data Integrity Failures",
	"CWE-494": "A08:2021 Software and Data Integrity Failures",
	"CWE-829": "A08:2021 Software and Data Integrity Failures",
	"CWE-345": "A08:2021 Software and Data Integrity Failures",
	"CWE-347": "A08:2021 Software and Data Integrity Failures",
	// A10: Server-Side Request Forgery
	"CWE-918": "A10:2021 Server-Side Request Forgery",
}

// OWASPFromCWE returns the OWASP Top 10 2021 category for a CWE id ("CWE-89" or
// bare "89"), or "" when there is no confident mapping.
func OWASPFromCWE(cwe string) string {
	c := strings.TrimSpace(cwe)
	if c == "" {
		return ""
	}
	if !strings.HasPrefix(strings.ToUpper(c), "CWE-") {
		c = "CWE-" + c
	}
	return owaspByCWE[strings.ToUpper(c)]
}

// BackfillOWASP sets each finding's OWASP from its CWE when OWASP is empty and a
// mapping exists, and reports how many it filled. It never overwrites an
// existing OWASP label.
func BackfillOWASP(findings []ReportFinding) int {
	n := 0
	for i := range findings {
		if findings[i].OWASP == "" {
			if cat := OWASPFromCWE(findings[i].CWE); cat != "" {
				findings[i].OWASP = cat
				n++
			}
		}
	}
	return n
}
