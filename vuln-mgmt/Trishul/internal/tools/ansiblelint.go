package internal

import (
	"encoding/json"
	"strings"

	"github.com/Armur-Ai/Trishul/internal/logger"
	utils "github.com/Armur-Ai/Trishul/pkg"
)

// RunAnsibleLint runs ansible-lint, a static linter for Ansible playbooks/roles.
func RunAnsibleLint(directory string) (map[string]interface{}, error) {
	logger.Info().Str("tool", "ansible-lint").Str("dir", directory).Msg("running")

	// ansible-lint exits non-zero when it reports findings; output is parsed
	// regardless of exit code. Only a missing binary / timeout is a hard error.
	out, err := RunToolCommandStdoutInDir(directory, "ansible-lint", "-f", "json", directory)
	if len(strings.TrimSpace(string(out))) == 0 && err != nil {
		logger.Warn().Str("tool", "ansible-lint").Err(err).Msg("tool execution failed, returning partial results")
		return utils.ConvertCategorizedResults(utils.InitCategorizedResults()), err
	}

	cat := CategorizeAnsibleLintResults(string(out), directory)
	return utils.ConvertCategorizedResults(cat), nil
}

func ansibleLintSeverity(sev string) string {
	switch strings.ToLower(sev) {
	case "blocker":
		return "CRITICAL"
	case "critical":
		return "HIGH"
	case "major":
		return "MEDIUM"
	case "minor":
		return "LOW"
	default:
		return "INFO"
	}
}

// CategorizeAnsibleLintResults parses ansible-lint's codeclimate JSON output, an
// array of {check_name,severity,description,location:{path,lines:{begin}}}.
func CategorizeAnsibleLintResults(results, directory string) map[string][]interface{} {
	categorized := utils.InitCategorizedResults()

	if strings.TrimSpace(results) == "" {
		return categorized
	}

	var issues []struct {
		CheckName   string `json:"check_name"`
		Severity    string `json:"severity"`
		Description string `json:"description"`
		Location    struct {
			Path  string `json:"path"`
			Lines struct {
				Begin int `json:"begin"`
			} `json:"lines"`
		} `json:"location"`
	}

	if err := json.Unmarshal([]byte(results), &issues); err != nil {
		logger.Error().Str("tool", "ansible-lint").Err(err).Msg("failed to parse results")
		return categorized
	}

	for _, issue := range issues {
		line := issue.Location.Lines.Begin
		finding := map[string]interface{}{
			"path":       strings.Replace(issue.Location.Path, directory, "", 1),
			"line":       line,
			"message":    issue.Description,
			"severity":   ansibleLintSeverity(issue.Severity),
			"check_id":   issue.CheckName,
			"confidence": "NA",
			"likelihood": "NA",
			"cwe":        []string{},
			"owasp":      []string{},
			"endLine":    line,
		}
		categorized[SECURITY_ISSUES] = append(categorized[SECURITY_ISSUES], finding)
	}

	return categorized
}
