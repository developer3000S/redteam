package internal

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Armur-Ai/Trishul/internal/logger"
	utils "github.com/Armur-Ai/Trishul/pkg"
)

// RunShellcheck runs ShellCheck, a static analysis tool for shell scripts.
// It enumerates shell scripts under the directory and lints them.
func RunShellcheck(directory string) (map[string]interface{}, error) {
	logger.Info().Str("tool", "shellcheck").Str("dir", directory).Msg("running")

	files := findShellScripts(directory)
	if len(files) == 0 {
		logger.Debug().Str("tool", "shellcheck").Msg("no shell scripts found, skipping")
		return utils.ConvertCategorizedResults(utils.InitCategorizedResults()), nil
	}

	args := append([]string{"-f", "json"}, files...)
	// ShellCheck exits non-zero when it reports findings, so output is parsed
	// regardless of exit code; only a missing binary / timeout is a hard error.
	out, err := RunToolCommandStdout("shellcheck", args...)
	if len(strings.TrimSpace(string(out))) == 0 && err != nil {
		logger.Warn().Str("tool", "shellcheck").Err(err).Msg("tool execution failed, returning partial results")
		return utils.ConvertCategorizedResults(utils.InitCategorizedResults()), err
	}

	cat := CategorizeShellcheckResults(string(out), directory)
	return utils.ConvertCategorizedResults(cat), nil
}

func findShellScripts(directory string) []string {
	var files []string
	_ = filepath.Walk(directory, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		if strings.HasSuffix(path, ".sh") || strings.HasSuffix(path, ".bash") {
			files = append(files, path)
		}
		return nil
	})
	return files
}

func shellcheckSeverity(level string) string {
	switch strings.ToLower(level) {
	case "error":
		return "HIGH"
	case "warning":
		return "MEDIUM"
	case "info":
		return "LOW"
	default:
		return "INFO"
	}
}

// CategorizeShellcheckResults parses ShellCheck JSON output. The default `-f json`
// format is a flat array; `-f json1` wraps it in {"comments":[...]}. Both handled.
func CategorizeShellcheckResults(results, directory string) map[string][]interface{} {
	categorized := utils.InitCategorizedResults()

	if strings.TrimSpace(results) == "" {
		return categorized
	}

	var comments []map[string]interface{}
	if err := json.Unmarshal([]byte(results), &comments); err != nil {
		// Try the wrapped json1 shape.
		var wrapped struct {
			Comments []map[string]interface{} `json:"comments"`
		}
		if err2 := json.Unmarshal([]byte(results), &wrapped); err2 != nil {
			logger.Error().Str("tool", "shellcheck").Err(err).Msg("failed to parse results")
			return categorized
		}
		comments = wrapped.Comments
	}

	for _, c := range comments {
		file, _ := c["file"].(string)
		line := 0
		if v, ok := c["line"].(float64); ok {
			line = int(v)
		}
		endLine := line
		if v, ok := c["endLine"].(float64); ok {
			endLine = int(v)
		}
		column := 0
		if v, ok := c["column"].(float64); ok {
			column = int(v)
		}
		level, _ := c["level"].(string)
		message, _ := c["message"].(string)
		checkID := ""
		if v, ok := c["code"].(float64); ok {
			checkID = fmt.Sprintf("SC%d", int(v))
		}

		finding := map[string]interface{}{
			"path":       strings.Replace(file, directory, "", 1),
			"line":       line,
			"column":     column,
			"message":    message,
			"severity":   shellcheckSeverity(level),
			"check_id":   checkID,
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
