package internal

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Armur-Ai/Trishul/internal/logger"
	utils "github.com/Armur-Ai/Trishul/pkg"
)

// RunBearer runs Bearer, a static SAST / data-flow (PII, secrets, OWASP) scanner.
func RunBearer(directory string) (map[string]interface{}, error) {
	logger.Info().Str("tool", "bearer").Str("dir", directory).Msg("running")

	// Bearer exits non-zero when findings are present, so output is parsed
	// regardless of exit code; only a missing binary / timeout is a hard error.
	out, err := RunToolCommandStdout("bearer", "scan", directory, "--format", "json", "--quiet", "--exit-code", "0")
	if len(strings.TrimSpace(string(out))) == 0 && err != nil {
		logger.Warn().Str("tool", "bearer").Err(err).Msg("tool execution failed, returning partial results")
		return utils.ConvertCategorizedResults(utils.InitCategorizedResults()), err
	}

	cat := CategorizeBearerResults(string(out), directory)
	return utils.ConvertCategorizedResults(cat), nil
}

func bearerSeverity(key string) string {
	switch strings.ToLower(key) {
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

// CategorizeBearerResults parses Bearer's JSON report. The top level is a map
// keyed by severity ("critical","high","medium","low","warning"), each holding a
// list of findings {id,title,description,cwe_ids,filename,line_number}.
func CategorizeBearerResults(results, directory string) map[string][]interface{} {
	categorized := utils.InitCategorizedResults()

	if strings.TrimSpace(results) == "" {
		return categorized
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(results), &parsed); err != nil {
		logger.Error().Str("tool", "bearer").Err(err).Msg("failed to parse results")
		return categorized
	}

	for severityKey, rawList := range parsed {
		list, ok := rawList.([]interface{})
		if !ok {
			continue
		}
		severity := bearerSeverity(severityKey)
		for _, raw := range list {
			item, ok := raw.(map[string]interface{})
			if !ok {
				continue
			}

			id, _ := item["id"].(string)
			title, _ := item["title"].(string)
			description, _ := item["description"].(string)
			filename, _ := item["filename"].(string)
			line := 0
			if v, ok := item["line_number"].(float64); ok {
				line = int(v)
			}

			message := title
			if message == "" {
				message = description
			}

			cwe := []string{}
			if rawCWE, ok := item["cwe_ids"].([]interface{}); ok {
				for _, c := range rawCWE {
					switch v := c.(type) {
					case string:
						cwe = append(cwe, fmt.Sprintf("CWE-%s", v))
					case float64:
						cwe = append(cwe, fmt.Sprintf("CWE-%d", int(v)))
					}
				}
			}

			finding := map[string]interface{}{
				"path":       strings.Replace(filename, directory, "", 1),
				"line":       line,
				"message":    message,
				"severity":   severity,
				"check_id":   id,
				"confidence": "NA",
				"likelihood": "NA",
				"cwe":        cwe,
				"owasp":      []string{},
				"endLine":    line,
			}
			categorized[SECURITY_ISSUES] = append(categorized[SECURITY_ISSUES], finding)
		}
	}

	return categorized
}
