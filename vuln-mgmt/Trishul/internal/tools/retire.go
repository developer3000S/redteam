package internal

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Armur-Ai/Trishul/internal/logger"
	utils "github.com/Armur-Ai/Trishul/pkg"
)

// RunRetire runs retire.js, a static scanner for JavaScript libraries with known
// vulnerabilities (software composition analysis).
func RunRetire(directory string) (map[string]interface{}, error) {
	logger.Info().Str("tool", "retire").Str("dir", directory).Msg("running")

	// retire exits non-zero (13) when vulnerabilities are found; output is parsed
	// regardless of exit code. Only a missing binary / timeout is a hard error.
	out, err := RunToolCommandStdout("retire", "--path", directory, "--outputformat", "json")
	if len(strings.TrimSpace(string(out))) == 0 && err != nil {
		logger.Warn().Str("tool", "retire").Err(err).Msg("tool execution failed, returning partial results")
		return utils.ConvertCategorizedResults(utils.InitCategorizedResults()), err
	}

	cat := CategorizeRetireResults(string(out), directory)
	return utils.ConvertCategorizedResults(cat), nil
}

type retireVuln struct {
	Severity    string `json:"severity"`
	Identifiers struct {
		CVE     []string `json:"CVE"`
		CWE     []string `json:"CWE"`
		Summary string   `json:"summary"`
		Issue   string   `json:"issue"`
	} `json:"identifiers"`
}

type retireResult struct {
	Component       string       `json:"component"`
	Version         string       `json:"version"`
	Vulnerabilities []retireVuln `json:"vulnerabilities"`
}

type retireData struct {
	File    string         `json:"file"`
	Results []retireResult `json:"results"`
}

func retireSeverity(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "CRITICAL"
	case "high":
		return "HIGH"
	case "medium":
		return "MEDIUM"
	case "low":
		return "LOW"
	default:
		return "INFO"
	}
}

// CategorizeRetireResults parses retire.js JSON output:
// {"data":[{"file","results":[{"component","version","vulnerabilities":[{"severity","identifiers":{CVE,summary}}]}]}]}
func CategorizeRetireResults(results, directory string) map[string][]interface{} {
	categorized := utils.InitCategorizedResults()

	if strings.TrimSpace(results) == "" {
		return categorized
	}

	var data []retireData
	var wrapped struct {
		Data []retireData `json:"data"`
	}
	if err := json.Unmarshal([]byte(results), &wrapped); err == nil && wrapped.Data != nil {
		data = wrapped.Data
	} else if err := json.Unmarshal([]byte(results), &data); err != nil {
		logger.Error().Str("tool", "retire").Err(err).Msg("failed to parse results")
		return categorized
	}

	for _, d := range data {
		for _, res := range d.Results {
			for _, vuln := range res.Vulnerabilities {
				checkID := res.Component
				if len(vuln.Identifiers.CVE) > 0 {
					checkID = vuln.Identifiers.CVE[0]
				}

				summary := vuln.Identifiers.Summary
				if summary == "" {
					summary = vuln.Identifiers.Issue
				}
				message := fmt.Sprintf("%s %s: %s", res.Component, res.Version, summary)

				cwe := []string{}
				cwe = append(cwe, vuln.Identifiers.CWE...)

				finding := map[string]interface{}{
					"path":       strings.Replace(d.File, directory, "", 1),
					"line":       0,
					"message":    message,
					"severity":   retireSeverity(vuln.Severity),
					"check_id":   checkID,
					"confidence": "NA",
					"likelihood": "NA",
					"cwe":        cwe,
					"owasp":      []string{},
					"endLine":    0,
				}
				categorized[SECURITY_ISSUES] = append(categorized[SECURITY_ISSUES], finding)
			}
		}
	}

	return categorized
}
