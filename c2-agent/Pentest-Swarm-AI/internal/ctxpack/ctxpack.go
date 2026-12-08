// Package ctxpack ingests a folder of the operator's own material — prior
// pentest reports, security-tool output, or a codebase — into a structured
// "context pack" the swarm can warm-start from: known endpoints and findings
// seed the blackboard (so the swarm skips rediscovery and goes straight to
// proving them), and a condensed text brief steers recon/planning.
//
// Parsing is deterministic and best-effort: the high-value tool formats
// (nuclei/httpx JSONL, nmap XML) are parsed structurally; everything else
// contributes URLs + a truncated text excerpt to the brief. Unknown or
// unreadable files are skipped, never fatal.
package ctxpack

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// ImportedFinding is a prior finding recovered from the context folder.
type ImportedFinding struct {
	Title    string
	Severity string
	Detail   string
	Source   string // file it came from
}

// Pack is the result of ingesting a context folder.
type Pack struct {
	Endpoints []string          // de-duplicated URLs/hosts discovered
	Findings  []ImportedFinding // prior findings
	Brief     string            // condensed text brief for agent prompts
	Sources   []string          // files ingested
}

// DefaultBriefBudget bounds the brief so a huge codebase/report can't blow the
// LLM context window; recon already budgets on top of this.
const DefaultBriefBudget = 24_000

var urlRe = regexp.MustCompile(`https?://[^\s"'<>)\]}]+`)

// Load walks dir and ingests everything it understands. briefBudget caps the
// brief size (0 → DefaultBriefBudget). It returns a Pack even when some files
// fail; the error is non-nil only when dir itself can't be read.
func Load(dir string, briefBudget int) (*Pack, error) {
	if briefBudget <= 0 {
		briefBudget = DefaultBriefBudget
	}
	if _, err := os.Stat(dir); err != nil {
		return nil, fmt.Errorf("context path: %w", err)
	}
	p := &Pack{}
	epSet := map[string]bool{}
	var brief strings.Builder

	addEndpoint := func(e string) {
		e = strings.TrimSpace(e)
		if e == "" || epSet[e] {
			return
		}
		epSet[e] = true
		p.Endpoints = append(p.Endpoints, e)
	}
	addBrief := func(label, text string) {
		if brief.Len() >= briefBudget {
			return
		}
		text = strings.TrimSpace(text)
		if text == "" {
			return
		}
		room := briefBudget - brief.Len()
		if len(text) > room {
			text = text[:room] + "…"
		}
		brief.WriteString("## " + label + "\n" + text + "\n\n")
	}

	walk := func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		// Skip the usual noise.
		base := d.Name()
		if strings.HasPrefix(base, ".") || base == "node_modules" {
			return nil
		}
		if fi, e := d.Info(); e == nil && fi.Size() > 8<<20 { // skip >8MB blobs
			return nil
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return nil
		}
		rel, _ := filepath.Rel(dir, path)
		kind := classify(path, b)
		switch kind {
		case kindNucleiJSONL:
			for _, f := range parseNucleiJSONL(b, rel) {
				p.Findings = append(p.Findings, f)
				if f.Detail != "" {
					addEndpoint(firstURL(f.Detail))
				}
			}
		case kindHTTPxJSONL:
			for _, u := range parseHTTPxJSONL(b) {
				addEndpoint(u)
			}
		case kindNmapXML:
			for _, u := range parseNmapXML(b) {
				addEndpoint(u)
			}
		case kindText:
			for _, u := range urlRe.FindAllString(string(b), -1) {
				addEndpoint(u)
			}
			addBrief(rel, string(b))
		case kindCode:
			// Light touch: record URLs and note the file; don't dump source.
			for _, u := range urlRe.FindAllString(string(b), -1) {
				addEndpoint(u)
			}
		}
		p.Sources = append(p.Sources, rel)
		return nil
	}

	// WalkDir calls walk once for a single-file root too, so this handles both.
	_ = filepath.WalkDir(dir, walk)

	sort.Strings(p.Endpoints)
	// Prepend a one-line summary so the brief always leads with the shape.
	summary := fmt.Sprintf("Imported from the operator's context folder: %d endpoints, %d prior findings, across %d files.\n\n",
		len(p.Endpoints), len(p.Findings), len(p.Sources))
	p.Brief = summary + brief.String()
	return p, nil
}

// ── classification ──────────────────────────────────────────────────────────

type kind int

const (
	kindSkip kind = iota
	kindText
	kindCode
	kindNucleiJSONL
	kindHTTPxJSONL
	kindNmapXML
)

var codeExt = map[string]bool{
	".go": true, ".js": true, ".ts": true, ".jsx": true, ".tsx": true, ".py": true,
	".java": true, ".rb": true, ".php": true, ".c": true, ".cpp": true, ".cs": true,
	".rs": true, ".kt": true, ".swift": true, ".scala": true, ".sh": true,
}
var textExt = map[string]bool{
	".md": true, ".txt": true, ".csv": true, ".html": true, ".htm": true,
	".log": true, ".yaml": true, ".yml": true, ".toml": true, ".ini": true, "": true,
}

func classify(path string, b []byte) kind {
	ext := strings.ToLower(filepath.Ext(path))
	head := b
	if len(head) > 4096 {
		head = head[:4096]
	}
	hs := string(head)
	if ext == ".xml" || strings.Contains(hs, "<nmaprun") {
		if strings.Contains(string(b[:minInt(len(b), 65536)]), "<nmaprun") {
			return kindNmapXML
		}
		return kindText
	}
	if ext == ".json" || ext == ".jsonl" || looksJSONL(hs) {
		if strings.Contains(hs, "\"template-id\"") || strings.Contains(hs, "\"template_id\"") {
			return kindNucleiJSONL
		}
		if strings.Contains(hs, "\"url\"") && (strings.Contains(hs, "\"status_code\"") || strings.Contains(hs, "\"status-code\"") || strings.Contains(hs, "\"webserver\"")) {
			return kindHTTPxJSONL
		}
		return kindText
	}
	if codeExt[ext] {
		return kindCode
	}
	if textExt[ext] {
		return kindText
	}
	return kindText
}

func looksJSONL(s string) bool {
	t := strings.TrimSpace(s)
	return strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")
}

// ── parsers ─────────────────────────────────────────────────────────────────

func parseNucleiJSONL(b []byte, source string) []ImportedFinding {
	var out []ImportedFinding
	sc := bufio.NewScanner(b2r(b))
	sc.Buffer(make([]byte, 0, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var n struct {
			TemplateID string `json:"template-id"`
			Info       struct {
				Name     string `json:"name"`
				Severity string `json:"severity"`
			} `json:"info"`
			Host      string `json:"host"`
			MatchedAt string `json:"matched-at"`
		}
		if json.Unmarshal([]byte(line), &n) != nil {
			continue
		}
		title := n.Info.Name
		if title == "" {
			title = n.TemplateID
		}
		if title == "" {
			continue
		}
		detail := n.MatchedAt
		if detail == "" {
			detail = n.Host
		}
		out = append(out, ImportedFinding{Title: title, Severity: strings.ToLower(n.Info.Severity), Detail: detail, Source: source})
	}
	return out
}

func parseHTTPxJSONL(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(b2r(b))
	sc.Buffer(make([]byte, 0, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var h struct {
			URL  string `json:"url"`
			Host string `json:"host"`
		}
		if json.Unmarshal([]byte(line), &h) != nil {
			continue
		}
		if h.URL != "" {
			out = append(out, h.URL)
		} else if h.Host != "" {
			out = append(out, h.Host)
		}
	}
	return out
}

func parseNmapXML(b []byte) []string {
	type service struct {
		Name string `xml:"name,attr"`
	}
	type state struct {
		State string `xml:"state,attr"`
	}
	type port struct {
		PortID  string  `xml:"portid,attr"`
		State   state   `xml:"state"`
		Service service `xml:"service"`
	}
	type address struct {
		Addr string `xml:"addr,attr"`
		Type string `xml:"addrtype,attr"`
	}
	type host struct {
		Addresses []address `xml:"address"`
		Ports     struct {
			Ports []port `xml:"port"`
		} `xml:"ports"`
	}
	type run struct {
		Hosts []host `xml:"host"`
	}
	var r run
	if xml.Unmarshal(b, &r) != nil {
		return nil
	}
	var out []string
	for _, h := range r.Hosts {
		ip := ""
		for _, a := range h.Addresses {
			if a.Type == "ipv4" || a.Type == "ipv6" || ip == "" {
				ip = a.Addr
			}
		}
		if ip == "" {
			continue
		}
		for _, pt := range h.Ports.Ports {
			if pt.State.State != "open" {
				continue
			}
			scheme := ""
			switch pt.Service.Name {
			case "http":
				scheme = "http://"
			case "https", "ssl/http":
				scheme = "https://"
			}
			if scheme != "" {
				out = append(out, scheme+ip+":"+pt.PortID)
			} else {
				out = append(out, ip+":"+pt.PortID)
			}
		}
	}
	return out
}

// ── helpers ─────────────────────────────────────────────────────────────────

func firstURL(s string) string {
	if m := urlRe.FindString(s); m != "" {
		return m
	}
	return ""
}

func b2r(b []byte) *strings.Reader { return strings.NewReader(string(b)) }

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
