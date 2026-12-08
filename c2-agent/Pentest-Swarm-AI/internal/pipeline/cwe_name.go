package pipeline

// cweNames maps a canonical CWE id to a short, human-readable weakness name for
// the common web/application CWEs. Names are the widely-used short forms (the
// same style as the CWE "SQL Injection"/"Cross-site Scripting" aliases), chosen
// so a report line reads cleanly. Only well-established entries are included; an
// unlisted CWE returns "" rather than a guessed label.
var cweNames = map[string]string{
	"CWE-16":   "Configuration",
	"CWE-20":   "Improper Input Validation",
	"CWE-22":   "Path Traversal",
	"CWE-77":   "Command Injection",
	"CWE-78":   "OS Command Injection",
	"CWE-79":   "Cross-site Scripting",
	"CWE-89":   "SQL Injection",
	"CWE-90":   "LDAP Injection",
	"CWE-94":   "Code Injection",
	"CWE-200":  "Exposure of Sensitive Information",
	"CWE-209":  "Generation of Error Message Containing Sensitive Information",
	"CWE-269":  "Improper Privilege Management",
	"CWE-285":  "Improper Authorization",
	"CWE-287":  "Improper Authentication",
	"CWE-295":  "Improper Certificate Validation",
	"CWE-306":  "Missing Authentication for Critical Function",
	"CWE-307":  "Improper Restriction of Excessive Authentication Attempts",
	"CWE-319":  "Cleartext Transmission of Sensitive Information",
	"CWE-326":  "Inadequate Encryption Strength",
	"CWE-327":  "Use of a Broken or Risky Cryptographic Algorithm",
	"CWE-328":  "Use of Weak Hash",
	"CWE-345":  "Insufficient Verification of Data Authenticity",
	"CWE-347":  "Improper Verification of Cryptographic Signature",
	"CWE-352":  "Cross-Site Request Forgery (CSRF)",
	"CWE-384":  "Session Fixation",
	"CWE-434":  "Unrestricted Upload of File with Dangerous Type",
	"CWE-476":  "NULL Pointer Dereference",
	"CWE-494":  "Download of Code Without Integrity Check",
	"CWE-502":  "Deserialization of Untrusted Data",
	"CWE-601":  "Open Redirect",
	"CWE-611":  "Improper Restriction of XML External Entity Reference",
	"CWE-614":  "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
	"CWE-639":  "Authorization Bypass Through User-Controlled Key",
	"CWE-732":  "Incorrect Permission Assignment for Critical Resource",
	"CWE-770":  "Allocation of Resources Without Limits or Throttling",
	"CWE-798":  "Use of Hard-coded Credentials",
	"CWE-862":  "Missing Authorization",
	"CWE-863":  "Incorrect Authorization",
	"CWE-916":  "Use of Password Hash With Insufficient Computational Effort",
	"CWE-918":  "Server-Side Request Forgery (SSRF)",
	"CWE-1004": "Sensitive Cookie Without 'HttpOnly' Flag",
	"CWE-1336": "Server-Side Template Injection",
}

// CWEName returns the short human-readable name for a CWE id in any common
// spelling (normalized via NormalizeCWE), or "" when the CWE is unknown to the
// curated table.
func CWEName(id string) string {
	return cweNames[NormalizeCWE(id)]
}
