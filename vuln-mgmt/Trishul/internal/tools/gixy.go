package internal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/Armur-Ai/Trishul/internal/logger"
	utils "github.com/Armur-Ai/Trishul/pkg"
)

// RunGixy runs Gixy, a static analyzer for nginx configuration files.
func RunGixy(directory string) (map[string]interface{}, error) {
	logger.Info().Str("tool", "gixy").Str("dir", directory).Msg("running")

	confs := findNginxConfigs(directory)
	if len(confs) == 0 {
		logger.Debug().Str("tool", "gixy").Msg("no nginx config files found, skipping")
		return utils.ConvertCategorizedResults(utils.InitCategorizedResults()), nil
	}

	args := append([]string{"--format", "json"}, confs...)
	// Gixy exits non-zero when it reports issues, so output is parsed regardless
	// of exit code; only a missing binary / timeout is a hard error.
	out, err := RunToolCommandStdout("gixy", args...)
	if len(strings.TrimSpace(string(out))) == 0 && err != nil {
		logger.Warn().Str("tool", "gixy").Err(err).Msg("tool execution failed, returning partial results")
		return utils.ConvertCategorizedResults(utils.InitCategorizedResults()), err
	}

	cat := CategorizeGixyResults(string(out), directory)
	return utils.ConvertCategorizedResults(cat), nil
}

func findNginxConfigs(directory string) []string {
	var files []string
	_ = filepath.Walk(directory, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		base := strings.ToLower(filepath.Base(path))
		if strings.HasSuffix(base, ".conf") || strings.Contains(base, "nginx") {
			files = append(files, path)
		}
		return nil
	})
	return files
}

// CategorizeGixyResults parses Gixy's JSON output, a flat array of issue objects
// {severity,reason,summary,plugin,description,config}.
func CategorizeGixyResults(results, directory string) map[string][]interface{} {
	categorized := utils.InitCategorizedResults()

	if strings.TrimSpace(results) == "" {
		return categorized
	}

	var issues []map[string]interface{}
	if err := json.Unmarshal([]byte(results), &issues); err != nil {
		// Some versions wrap findings under a key.
		var wrapped map[string][]map[string]interface{}
		if err2 := json.Unmarshal([]byte(results), &wrapped); err2 != nil {
			logger.Error().Str("tool", "gixy").Err(err).Msg("failed to parse results")
			return categorized
		}
		for _, v := range wrapped {
			issues = append(issues, v...)
		}
	}

	for _, issue := range issues {
		severity, _ := issue["severity"].(string)
		plugin, _ := issue["plugin"].(string)
		summary, _ := issue["summary"].(string)
		reason, _ := issue["reason"].(string)
		path, _ := issue["path"].(string)

		message := summary
		if reason != "" {
			if message != "" {
				message = message + ": " + reason
			} else {
				message = reason
			}
		}

		sev := strings.ToUpper(severity)
		if sev == "" || sev == "UNSPECIFIED" {
			sev = "INFO"
		}

		finding := map[string]interface{}{
			"path":       strings.Replace(path, directory, "", 1),
			"line":       0,
			"message":    message,
			"severity":   sev,
			"check_id":   plugin,
			"confidence": "NA",
			"likelihood": "NA",
			"cwe":        []string{},
			"owasp":      []string{},
			"endLine":    0,
		}
		categorized[SECURITY_ISSUES] = append(categorized[SECURITY_ISSUES], finding)
	}

	return categorized
}
