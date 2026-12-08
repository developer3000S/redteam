package internal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/Armur-Ai/Trishul/internal/logger"
	utils "github.com/Armur-Ai/Trishul/pkg"
)

// RunTflint runs TFLint, a static linter for Terraform configurations.
func RunTflint(directory string) (map[string]interface{}, error) {
	logger.Info().Str("tool", "tflint").Str("dir", directory).Msg("running")

	if !hasTerraformFiles(directory) {
		logger.Debug().Str("tool", "tflint").Msg("no terraform files found, skipping")
		return utils.ConvertCategorizedResults(utils.InitCategorizedResults()), nil
	}

	// TFLint exits non-zero when it finds issues; output is parsed regardless of
	// exit code. Only a missing binary / timeout is a hard error.
	out, err := RunToolCommandStdoutInDir(directory, "tflint", "--format", "json", "--recursive")
	if len(strings.TrimSpace(string(out))) == 0 && err != nil {
		logger.Warn().Str("tool", "tflint").Err(err).Msg("tool execution failed, returning partial results")
		return utils.ConvertCategorizedResults(utils.InitCategorizedResults()), err
	}

	cat := CategorizeTflintResults(string(out), directory)
	return utils.ConvertCategorizedResults(cat), nil
}

func hasTerraformFiles(directory string) bool {
	found := false
	_ = filepath.Walk(directory, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		if strings.HasSuffix(path, ".tf") {
			found = true
		}
		return nil
	})
	return found
}

func tflintSeverity(sev string) string {
	switch strings.ToLower(sev) {
	case "error":
		return "HIGH"
	case "warning":
		return "MEDIUM"
	case "notice", "info":
		return "LOW"
	default:
		return "INFO"
	}
}

// CategorizeTflintResults parses TFLint JSON output:
// {"issues":[{"rule":{"name","severity"},"message","range":{"filename","start":{"line"}}}]}
func CategorizeTflintResults(results, directory string) map[string][]interface{} {
	categorized := utils.InitCategorizedResults()

	if strings.TrimSpace(results) == "" {
		return categorized
	}

	var parsed struct {
		Issues []struct {
			Rule struct {
				Name     string `json:"name"`
				Severity string `json:"severity"`
			} `json:"rule"`
			Message string `json:"message"`
			Range   struct {
				Filename string `json:"filename"`
				Start    struct {
					Line   int `json:"line"`
					Column int `json:"column"`
				} `json:"start"`
				End struct {
					Line int `json:"line"`
				} `json:"end"`
			} `json:"range"`
		} `json:"issues"`
	}

	if err := json.Unmarshal([]byte(results), &parsed); err != nil {
		logger.Error().Str("tool", "tflint").Err(err).Msg("failed to parse results")
		return categorized
	}

	for _, issue := range parsed.Issues {
		endLine := issue.Range.End.Line
		if endLine == 0 {
			endLine = issue.Range.Start.Line
		}
		finding := map[string]interface{}{
			"path":       strings.Replace(issue.Range.Filename, directory, "", 1),
			"line":       issue.Range.Start.Line,
			"column":     issue.Range.Start.Column,
			"message":    issue.Message,
			"severity":   tflintSeverity(issue.Rule.Severity),
			"check_id":   issue.Rule.Name,
			"confidence": "NA",
			"likelihood": "NA",
			"cwe":        []string{},
			"owasp":      []string{},
			"endLine":    endLine,
		}
		categorized[SECURITY_ISSUES] = append(categorized[SECURITY_ISSUES], finding)
	}

	return categorized
}
