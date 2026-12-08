package internal

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Armur-Ai/Trishul/internal/logger"
	utils "github.com/Armur-Ai/Trishul/pkg"
)

// RunSobelow runs Sobelow, a static security analysis tool for Elixir Phoenix
// applications. It requires a Mix project (invoked via `mix sobelow`).
func RunSobelow(directory string) (map[string]interface{}, error) {
	logger.Info().Str("tool", "sobelow").Str("dir", directory).Msg("running")

	out, err := RunToolCommandStdoutInDir(directory, "mix", "sobelow", "--format", "json")
	if len(strings.TrimSpace(string(out))) == 0 && err != nil {
		logger.Warn().Str("tool", "sobelow").Err(err).Msg("tool execution failed, returning partial results")
		return utils.ConvertCategorizedResults(utils.InitCategorizedResults()), err
	}

	cat := CategorizeSobelowResults(string(out), directory)
	return utils.ConvertCategorizedResults(cat), nil
}

// asInt coerces a JSON value that may be a number or a numeric string to int.
func asInt(v interface{}) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case string:
		var n int
		if _, err := fmt.Sscanf(t, "%d", &n); err == nil {
			return n
		}
	}
	return 0
}

// CategorizeSobelowResults parses Sobelow JSON output:
// {"findings":{"high_confidence":[{type,file,line}],"medium_confidence":[...],"low_confidence":[...]}}
func CategorizeSobelowResults(results, directory string) map[string][]interface{} {
	categorized := utils.InitCategorizedResults()

	if strings.TrimSpace(results) == "" {
		return categorized
	}

	var parsed struct {
		Findings map[string][]map[string]interface{} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(results), &parsed); err != nil {
		logger.Error().Str("tool", "sobelow").Err(err).Msg("failed to parse results")
		return categorized
	}

	confidenceToSeverity := map[string]string{
		"high_confidence":   "HIGH",
		"medium_confidence": "MEDIUM",
		"low_confidence":    "LOW",
	}

	for bucket, findings := range parsed.Findings {
		severity, ok := confidenceToSeverity[bucket]
		if !ok {
			severity = "INFO"
		}
		for _, f := range findings {
			findingType, _ := f["type"].(string)
			file, _ := f["file"].(string)
			line := asInt(f["line"])

			message := findingType
			if details, ok := f["details"].(string); ok && details != "" {
				message = fmt.Sprintf("%s: %s", findingType, details)
			}

			finding := map[string]interface{}{
				"path":       strings.Replace(file, directory, "", 1),
				"line":       line,
				"message":    message,
				"severity":   severity,
				"check_id":   findingType,
				"confidence": strings.ToUpper(strings.TrimSuffix(bucket, "_confidence")),
				"likelihood": "NA",
				"cwe":        []string{},
				"owasp":      []string{},
				"endLine":    line,
			}
			categorized[SECURITY_ISSUES] = append(categorized[SECURITY_ISSUES], finding)
		}
	}

	return categorized
}
