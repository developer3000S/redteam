package scope

import "testing"

func TestValidate_DomainExactMatch(t *testing.T) {
	def := ScopeDefinition{AllowedDomains: []string{"example.com"}}
	if err := Validate("example.com", def); err != nil {
		t.Fatalf("exact domain should be in scope: %v", err)
	}
}

func TestValidate_DomainSubdomainMatch(t *testing.T) {
	def := ScopeDefinition{AllowedDomains: []string{"example.com"}}
	// "api.example.com" should be allowed because example.com covers subdomains.
	if err := Validate("api.example.com", def); err != nil {
		t.Fatalf("subdomain should inherit parent scope: %v", err)
	}
}

func TestValidate_DomainWildcard(t *testing.T) {
	def := ScopeDefinition{AllowedDomains: []string{"*.example.com"}}
	if err := Validate("api.example.com", def); err != nil {
		t.Fatalf("wildcard should match: %v", err)
	}
	if err := Validate("other.com", def); err == nil {
		t.Fatal("unrelated domain should NOT match wildcard")
	}
}

func TestValidate_DomainURL(t *testing.T) {
	def := ScopeDefinition{AllowedDomains: []string{"example.com"}}
	if err := Validate("https://api.example.com/v1/users", def); err != nil {
		t.Fatalf("URL with in-scope host should pass: %v", err)
	}
}

func TestValidate_IPInCIDR(t *testing.T) {
	def := ScopeDefinition{AllowedCIDRs: []string{"10.0.0.0/24"}}
	if err := Validate("10.0.0.42", def); err != nil {
		t.Fatalf("IP in CIDR should pass: %v", err)
	}
	if err := Validate("10.0.1.1", def); err == nil {
		t.Fatal("IP outside CIDR should fail")
	}
}

func TestValidate_ExcludedCIDRWins(t *testing.T) {
	def := ScopeDefinition{
		AllowedCIDRs:  []string{"10.0.0.0/8"},
		ExcludedCIDRs: []string{"10.1.0.0/16"},
	}
	if err := Validate("10.2.0.1", def); err != nil {
		t.Fatal("allowed IP should pass")
	}
	if err := Validate("10.1.5.5", def); err == nil {
		t.Fatal("excluded CIDR should override allowed")
	}
}

func TestValidate_EmptyScopeRefused(t *testing.T) {
	if err := Validate("example.com", ScopeDefinition{}); err == nil {
		t.Fatal("empty scope must refuse everything")
	}
}

func TestValidateCommand_CatchesOutOfScopeArg(t *testing.T) {
	def := ScopeDefinition{AllowedDomains: []string{"example.com"}}
	if err := ValidateCommand("nmap -sV example.com", def); err != nil {
		t.Fatalf("in-scope command should pass: %v", err)
	}
	if err := ValidateCommand("curl http://evil.com/payload http://example.com/", def); err == nil {
		t.Fatal("out-of-scope domain in command should fail")
	}
}

func TestValidateCommand_IgnoresCommonNonTargets(t *testing.T) {
	def := ScopeDefinition{AllowedDomains: []string{"example.com"}}
	// github.com is a known non-target (tooling URL), shouldn't trip validation.
	if err := ValidateCommand("nuclei -u example.com -templates github.com/projectdiscovery/nuclei-templates", def); err != nil {
		t.Fatalf("non-target domains should be skipped: %v", err)
	}
}

func TestValidateCommand_IgnoresEmailDomainInBody(t *testing.T) {
	// Loopback-only scope, as a --lab / localhost API scan uses.
	def := ScopeDefinition{AllowedCIDRs: []string{"127.0.0.1/32"}}
	// An httpreq signup step whose JSON body carries an email at example.com —
	// the request target (the --url) is in scope; the email domain must not be
	// mistaken for an out-of-scope scan target.
	cmd := `httpreq --method POST --url http://127.0.0.1/identity/api/auth/signup --body '{"email":"atk_abc@example.com","password":"x"}'`
	if err := ValidateCommand(cmd, def); err != nil {
		t.Fatalf("email domain in body should not trip scope validation: %v", err)
	}
	// But a bare out-of-scope target (not an email) must still be caught.
	if err := ValidateCommand("httpreq --url http://evil.com/x", def); err == nil {
		t.Fatal("bare out-of-scope --url target should still fail")
	}
}

func TestValidateAndLog_PassThrough(t *testing.T) {
	def := ScopeDefinition{AllowedDomains: []string{"example.com"}}
	if err := ValidateAndLog("unit-test", "example.com", def); err != nil {
		t.Fatalf("in-scope target should pass ValidateAndLog: %v", err)
	}
	if err := ValidateAndLog("unit-test", "evil.com", def); err == nil {
		t.Fatal("out-of-scope target should fail ValidateAndLog")
	}
}

// Ported from PR #91 (fix(scope): validate the host a target points at, not its
// path) and #87/#88. A schemeless host/path must validate its host, and a path
// segment in a command must not be read as a host.
func TestValidate_SchemelessHostPath(t *testing.T) {
	def := ScopeDefinition{AllowedCIDRs: []string{"192.168.95.132/32"}}
	for _, target := range []string{
		"192.168.95.132/site.php?id=2",
		"192.168.95.132/admin/admin.php",
		"192.168.95.132:8080/site.php",
		"192.168.95.132?id=2",
	} {
		if err := Validate(target, def); err != nil {
			t.Errorf("schemeless host/path %q should be in scope: %v", target, err)
		}
	}
	if err := Validate("192.168.0.1/x", def); err == nil {
		t.Fatal("out-of-scope schemeless host/path should still fail")
	}
}

func TestValidateCommand_IgnoresURLPathSegments(t *testing.T) {
	def := ScopeDefinition{AllowedCIDRs: []string{"192.168.95.0/24"}}
	for _, cmd := range []string{
		`sqlmap -u "http://192.168.95.132/admin/admin.php?id=1" --batch`,
		"nuclei -u http://192.168.95.132/site.php?id=2 -t x.yaml",
		`ffuf -u http://192.168.95.132/admin/config.json -w /tmp/out/report.json`,
	} {
		if err := ValidateCommand(cmd, def); err != nil {
			t.Errorf("in-scope target with a path should pass: %q: %v", cmd, err)
		}
	}
	// Skipping the path must not skip the out-of-scope host it belongs to.
	if err := ValidateCommand("curl http://10.10.10.10/admin/x.php", def); err == nil {
		t.Fatal("out-of-scope host should still be blocked")
	}
}
