package cli

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/authz"
)

// ensureAuthorized is the operator authorization gate. Before the swarm sends
// attack traffic at a real target, the operator must affirm — once — that they
// are authorized to test it and accept the Responsible Use terms. The
// affirmation is recorded locally (a receipt that seeds the audit trail).
//
// It is exempt for the bundled, intentionally-vulnerable --lab targets, the
// offline --demo, and --dry-run (which sends no attack traffic). It fails
// CLOSED: a non-interactive session with no prior acceptance and no explicit
// --authorized / PENTESTSWARM_AUTHORIZED is blocked, not waved through.
func ensureAuthorized(cmd *cobra.Command, target, scope string, demo, lab, dryRun bool) error {
	// Legal-by-construction / no-traffic paths never prompt.
	if demo || lab || dryRun {
		return nil
	}

	flagSet, _ := cmd.Flags().GetBool("authorized")
	envSet := isTruthy(os.Getenv("PENTESTSWARM_AUTHORIZED"))

	// Already affirmed the current terms → a one-line per-run reminder, no prompt.
	if ok, a := authz.Accepted(); ok {
		if !quiet {
			fmt.Printf("  %s %s %s\n", colorDim("[authorized]"),
				colorBold(target), colorDim("— you affirm written authorization (accepted "+a.AcceptedAt.Format("2006-01-02")+")"))
		}
		authz.LogRun(target, scope, "prior-acceptance")
		return nil
	}

	// Explicit non-interactive affirmation (CI / scripts): record + proceed.
	if flagSet || envSet {
		method := "flag"
		if envSet && !flagSet {
			method = "env"
		}
		if _, err := authz.Record(method); err != nil && !quiet {
			fmt.Printf("  %s could not record authorization receipt: %v\n", colorDim("[authorized]"), err)
		}
		if !quiet {
			fmt.Printf("  %s %s %s\n", colorDim("[authorized]"), colorBold(target),
				colorDim("— affirmed via "+method+" (you confirm written authorization)"))
		}
		authz.LogRun(target, scope, method)
		return nil
	}

	// Interactive: show the terms and require the exact confirm phrase.
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Println()
		fmt.Println(authz.Terms(target))
		fmt.Printf("\n  Type %s to confirm you are authorized to test this target: ",
			colorCyan(authz.ConfirmPhrase))
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != authz.ConfirmPhrase {
			return fmt.Errorf("authorization not confirmed — aborting.\n  %s",
				colorDim("Run a bundled legal target instead: pentestswarm scan --lab"))
		}
		if _, err := authz.Record("interactive"); err != nil && !quiet {
			fmt.Printf("  %s could not record authorization receipt: %v\n", colorDim("[authorized]"), err)
		}
		fmt.Printf("  %s recorded — you won't be asked again unless the terms change.\n\n", colorDim("[authorized]"))
		authz.LogRun(target, scope, "interactive")
		return nil
	}

	// Non-interactive and not previously affirmed → fail closed.
	return fmt.Errorf("%w\n  Affirm authorization one of these ways, then re-run:\n"+
		"    1) %s   (run once in a terminal to accept the Responsible Use terms)\n"+
		"    2) %s\n"+
		"    3) %s\n"+
		"  Or test a bundled legal target instead: %s",
		authz.NotAcceptedError{Target: target},
		colorCyan("pentestswarm scan "+target+" --scope "+target),
		colorCyan("pentestswarm scan ... --authorized"),
		colorCyan("export PENTESTSWARM_AUTHORIZED=1"),
		colorCyan("pentestswarm scan --lab"))
}

// isTruthy reports whether an env value means "on".
func isTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "y", "on":
		return true
	}
	return false
}
