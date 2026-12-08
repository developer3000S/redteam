// Package authz implements the operator authorization gate: before the swarm
// sends attack traffic at a real target, the operator must affirm — once — that
// they are authorized to test it and accept the Responsible Use terms. The
// affirmation is recorded locally (a timestamped receipt), which also seeds the
// enterprise audit trail.
//
// This is a deliberate, load-bearing safety control. An AI pentest tool that
// will happily attack any host it's pointed at is how the Artex upstream ended
// up linked to real-world breaches. Scope is already enforced fail-closed in
// internal/scope; this adds the human accountability layer on top.
//
// Bundled, intentionally-vulnerable targets (--lab) and the offline --demo are
// exempt: they are legal by construction, so they never prompt.
package authz

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// TermsVersion is bumped whenever the Responsible Use terms materially change,
// which re-prompts previously-accepted operators so acceptance always maps to
// the terms they actually saw.
const TermsVersion = "2026-11-01"

// Acceptance is the recorded authorization receipt, persisted locally. It is
// intentionally simple and append-friendly so it can seed an audit trail.
type Acceptance struct {
	AcceptedAt   time.Time `json:"accepted_at"`
	TermsVersion string    `json:"terms_version"`
	Method       string    `json:"method"` // "interactive" | "flag" | "env"
	User         string    `json:"user,omitempty"`
}

// statePath returns the acceptance-receipt path under the tool's config dir
// (~/.pentestswarm/authorization.json), matching where config.yaml lives.
func statePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".pentestswarm", "authorization.json"), nil
}

// Accepted reports whether the current terms have already been accepted, and
// returns the stored receipt when so. A receipt for an older TermsVersion does
// not count — the operator must re-affirm against the current terms.
func Accepted() (bool, Acceptance) {
	p, err := statePath()
	if err != nil {
		return false, Acceptance{}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return false, Acceptance{}
	}
	var a Acceptance
	if json.Unmarshal(b, &a) != nil {
		return false, Acceptance{}
	}
	if a.TermsVersion != TermsVersion {
		return false, a
	}
	return true, a
}

// Record writes the acceptance receipt for the current terms. method records
// how it was given (interactive prompt, --authorized flag, or env var) for the
// audit trail. It best-effort creates the config dir.
func Record(method string) (Acceptance, error) {
	p, err := statePath()
	if err != nil {
		return Acceptance{}, err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return Acceptance{}, err
	}
	a := Acceptance{AcceptedAt: time.Now().UTC(), TermsVersion: TermsVersion, Method: method}
	if u := os.Getenv("USER"); u != "" {
		a.User = u
	}
	b, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return Acceptance{}, err
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		return Acceptance{}, err
	}
	return a, nil
}

// RunRecord is one line of the authorization audit log: evidence that, for a
// specific run, the operator affirmed authorization for a specific target and
// scope. Append-only JSONL so it can't be silently rewritten.
type RunRecord struct {
	At     time.Time `json:"at"`
	Target string    `json:"target"`
	Scope  string    `json:"scope"`
	Method string    `json:"method"` // how authorization was affirmed
	User   string    `json:"user,omitempty"`
}

// logPath is the append-only authorization audit log.
func logPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".pentestswarm", "authorization.log"), nil
}

// LogRun appends a timestamped authorization record for a real-target run. This
// is deliberately per-target (not just the one-time terms acceptance) so there
// is a durable receipt that the operator affirmed authorization for THIS target
// on THIS date — the evidence trail behind "you are solely responsible". It is
// best-effort: a logging failure never blocks a run.
func LogRun(target, scope, method string) {
	p, err := logPath()
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return
	}
	r := RunRecord{At: time.Now().UTC(), Target: target, Scope: scope, Method: method, User: os.Getenv("USER")}
	b, err := json.Marshal(r)
	if err != nil {
		return
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = f.Write(append(b, '\n'))
}

// Terms is the authorization affirmation shown at the interactive gate. It is
// deliberately short and unambiguous — the full policy lives in
// docs/RESPONSIBLE_USE.md.
func Terms(target string) string {
	return fmt.Sprintf(`  ─────────────────────────────────────────────────────────────────────
  AUTHORIZED USE ONLY — please read

  You are about to launch an autonomous offensive security campaign against:

      %s

  By continuing you affirm that:
    • You OWN this target, or hold EXPLICIT WRITTEN AUTHORIZATION to test it,
      within an agreed scope and time window.
    • You are solely responsible for ensuring your use is lawful in your
      jurisdiction (CFAA, Computer Misuse Act, GDPR and equivalents apply).
    • You will not use this tool to access, disrupt, or exfiltrate data from
      any system you are not authorized to test.

  Unauthorized access to computer systems is a crime. The authors accept no
  liability for misuse. Full terms: docs/RESPONSIBLE_USE.md
  ─────────────────────────────────────────────────────────────────────`, target)
}

// ConfirmPhrase is what the operator must type to pass the interactive gate.
const ConfirmPhrase = "I AGREE"

// NotAcceptedError is returned when authorization has not been affirmed and the
// session is non-interactive (so the gate cannot prompt). It fails closed.
type NotAcceptedError struct{ Target string }

func (e NotAcceptedError) Error() string {
	return "authorization required: you must affirm you are authorized to test " + e.Target
}
