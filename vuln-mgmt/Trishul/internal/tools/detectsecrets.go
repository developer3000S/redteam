package internal

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Armur-Ai/Trishul/internal/logger"
	utils "github.com/Armur-Ai/Trishul/pkg"
)

// RunDetectSecrets runs Yelp's detect-secrets scanner over a directory.
// detect-secrets is a static secret scanner (no network, no running target).
func RunDetectSecrets(directory string) (map[string]interface{}, error) {
	logger.Info().Str("tool", "detect-secrets").Str("dir", directory).Msg("running")

	out, err := RunToolCommandStdoutInDir(directory, "detect-secrets", "scan", directory)
	if err != nil {
		logger.Warn().Str("tool", "detect-secrets").Err(err).Msg("tool execution failed, returning partial results")
		return utils.ConvertCategorizedResults(utils.InitCategorizedResults()), err
	}

	cat := CategorizeDetectSecretsResults(string(out), directory)
	return utils.ConvertCategorizedResults(cat), nil
}

// CategorizeDetectSecretsResults parses detect-secrets JSON output.
// Shape: {"results": {"<file>": [{"type","line_number","hashed_secret"}]}}
func CategorizeDetectSecretsResults(results, directory string) map[string][]interface{} {
	categorized := utils.InitCategorizedResults()

	if strings.TrimSpace(results) == "" {
		return categorized
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(results), &parsed); err != nil {
		logger.Error().Str("tool", "detect-secrets").Err(err).Msg("failed to parse results")
		return categorized
	}

	resultsMap, ok := parsed["results"].(map[string]interface{})
	if !ok {
		return categorized
	}

	for file, rawList := range resultsMap {
		list, ok := rawList.([]interface{})
		if !ok {
			continue
		}
		for _, raw := range list {
			item, ok := raw.(map[string]interface{})
			if !ok {
				continue
			}

			secretType, _ := item["type"].(string)
			lineNum := 0
			if ln, ok := item["line_number"].(float64); ok {
				lineNum = int(ln)
			}

			finding := map[string]interface{}{
				"path":       strings.Replace(file, directory, "", 1),
				"line":       lineNum,
				"message":    fmt.Sprintf("Potential secret detected: %s", secretType),
				"severity":   "HIGH",
				"check_id":   secretType,
				"confidence": "NA",
				"likelihood": "NA",
				"cwe":        []string{"CWE-798"},
				"owasp":      []string{},
				"endLine":    lineNum,
			}
			categorized[SECURITY_ISSUES] = append(categorized[SECURITY_ISSUES], finding)
		}
	}

	return categorized
}
