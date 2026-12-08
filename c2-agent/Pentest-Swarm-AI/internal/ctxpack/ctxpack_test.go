package ctxpack

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadParsesToolOutput(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// nuclei JSONL
	write("nuclei.jsonl",
		`{"template-id":"CVE-2021-44228","info":{"name":"Log4Shell RCE","severity":"critical"},"host":"app.example.com","matched-at":"https://app.example.com/api/login"}`+"\n"+
			`{"template-id":"tech-detect","info":{"name":"Nginx","severity":"info"},"host":"app.example.com","matched-at":"https://app.example.com/"}`+"\n")
	// httpx JSONL
	write("httpx.json",
		`{"url":"https://app.example.com/admin","host":"app.example.com","status_code":200,"webserver":"nginx"}`+"\n"+
			`{"url":"https://app.example.com/api/v2/users","host":"app.example.com","status_code":401,"webserver":"nginx"}`+"\n")
	// nmap XML
	write("scan.xml", `<?xml version="1.0"?><nmaprun><host><address addr="10.0.0.5" addrtype="ipv4"/><ports><port portid="443"><state state="open"/><service name="https"/></port><port portid="22"><state state="open"/><service name="ssh"/></port></ports></host></nmaprun>`)
	// prior report
	write("report.md", "# Prior pentest\nFound an IDOR at https://app.example.com/api/v2/orders/{id}. Fix auth.")

	p, err := Load(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Findings from nuclei
	if len(p.Findings) != 2 {
		t.Errorf("findings = %d, want 2", len(p.Findings))
	}
	var sawLog4shell bool
	for _, f := range p.Findings {
		if strings.Contains(f.Title, "Log4Shell") && f.Severity == "critical" {
			sawLog4shell = true
		}
	}
	if !sawLog4shell {
		t.Error("missing the Log4Shell critical finding")
	}
	// Endpoints from all sources
	joined := strings.Join(p.Endpoints, " ")
	for _, want := range []string{
		"https://app.example.com/admin",          // httpx
		"https://app.example.com/api/v2/users",   // httpx
		"https://10.0.0.5:443",                   // nmap open https
		"https://app.example.com/api/v2/orders/", // report URL (regex stops at {)
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("endpoints missing %q; got: %s", want, joined)
		}
	}
	// ssh:22 should NOT become an http endpoint (no scheme), but may be host:port
	if strings.Contains(joined, "https://10.0.0.5:22") {
		t.Error("ssh port shouldn't be an https endpoint")
	}
	// Brief has the summary + report text
	if !strings.Contains(p.Brief, "prior findings") || !strings.Contains(p.Brief, "Prior pentest") {
		t.Errorf("brief missing summary/report: %q", p.Brief)
	}
}

func TestLoadMissingDir(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope"), 0); err == nil {
		t.Fatal("expected error for missing dir")
	}
}
