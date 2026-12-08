package internal

import (
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/Armur-Ai/Trishul/internal/logger"
	utils "github.com/Armur-Ai/Trishul/pkg"
)

// RunSecretlint runs secretlint, a pluggable static scanner for committed secrets.
func RunSecretlint(directory string) (map[string]interface{}, error) {
	logger.Info().Str("tool", "secretlint").Str("dir", directory).Msg("running")

	// secretlint expands glob patterns internally, so a single pattern arg is
	// passed rather than relying on shell globbing.
	pattern := filepath.Join(directory, "**/*")

	// secretlint exits non-zero when it reports findings; output is parsed
	// regardless of exit code. Only a missing binary / timeout is a hard error.
	out, err := RunToolCommandStdoutInDir(directory, "secretlint", "--format", "json", pattern)
	if len(strings.TrimSpace(string(out))) == 0 && err != nil {
		logger.Warn().Str("tool", "secretlint").Err(err).Msg("tool execution failed, returning partial results")
		return utils.ConvertCategorizedResults(utils.InitCategorizedResults()), err
	}

	cat := CategorizeSecretlintResults(string(out), directory)
	return utils.ConvertCategorizedResults(cat), nil
}

// secretlintSeverity normalizes textlint-style severities, which may be a numeric
// level (2=error, 1=warning) or a string.
func secretlintSeverity(raw interface{}) string {
	switch v := raw.(type) {
	case float64:
		switch int(v) {
		case 2:
			return "HIGH"
		case 1:
			return "MEDIUM"
		default:
			return "INFO"
		}
	case string:
		switch strings.ToLower(v) {
		case "error":
			return "HIGH"
		case "warning", "warn":
			return "MEDIUM"
		case "info":
			return "LOW"
		}
	}
	return "HIGH"
}

// CategorizeSecretlintResults parses secretlint's JSON output (textlint-compatible):
// [{"filePath","messages":[{"ruleId","message","line","column","severity"}]}]
func CategorizeSecretlintResults(results, directory string) map[string][]interface{} {
	categorized := utils.InitCategorizedResults()

	if strings.TrimSpace(results) == "" {
		return categorized
	}

	var files []struct {
		FilePath string                   `json:"filePath"`
		Messages []map[string]interface{} `json:"messages"`
	}

	if err := json.Unmarshal([]byte(results), &files); err != nil {
		logger.Error().Str("tool", "secretlint").Err(err).Msg("failed to parse results")
		return categorized
	}

	for _, f := range files {
		for _, msg := range f.Messages {
			ruleID, _ := msg["ruleId"].(string)
			message, _ := msg["message"].(string)
			line := 0
			if v, ok := msg["line"].(float64); ok {
				line = int(v)
			}
			column := 0
			if v, ok := msg["column"].(float64); ok {
				column = int(v)
			}

			finding := map[string]interface{}{
				"path":       strings.Replace(f.FilePath, directory, "", 1),
				"line":       line,
				"column":     column,
				"message":    message,
				"severity":   secretlintSeverity(msg["severity"]),
				"check_id":   ruleID,
				"confidence": "NA",
				"likelihood": "NA",
				"cwe":        []string{"CWE-798"},
				"owasp":      []string{},
				"endLine":    line,
			}
			categorized[SECURITY_ISSUES] = append(categorized[SECURITY_ISSUES], finding)
		}
	}

	return categorized
}
