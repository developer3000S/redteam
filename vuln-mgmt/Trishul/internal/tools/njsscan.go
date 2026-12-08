package internal

import (
	"encoding/json"
	"strings"

	"github.com/Armur-Ai/Trishul/internal/logger"
	utils "github.com/Armur-Ai/Trishul/pkg"
)

// RunNjsscan runs njsscan, a static (SAST) scanner for Node.js applications.
func RunNjsscan(directory string) (map[string]interface{}, error) {
	logger.Info().Str("tool", "njsscan").Str("dir", directory).Msg("running")

	out, err := RunToolCommandStdout("njsscan", "--json", directory)
	if len(strings.TrimSpace(string(out))) == 0 && err != nil {
		logger.Warn().Str("tool", "njsscan").Err(err).Msg("tool execution failed, returning partial results")
		return utils.ConvertCategorizedResults(utils.InitCategorizedResults()), err
	}

	cat := CategorizeNjsscanResults(string(out), directory)
	return utils.ConvertCategorizedResults(cat), nil
}

func njsscanSeverity(sev string) string {
	switch strings.ToUpper(sev) {
	case "ERROR":
		return "HIGH"
	case "WARNING":
		return "MEDIUM"
	case "INFO":
		return "INFO"
	default:
		return "INFO"
	}
}

// CategorizeNjsscanResults parses njsscan JSON output. The "nodejs" and
// "templates" sections map rule id -> {files:[{file_path,match_lines}],metadata:{severity,cwe,description}}.
func CategorizeNjsscanResults(results, directory string) map[string][]interface{} {
	categorized := utils.InitCategorizedResults()

	if strings.TrimSpace(results) == "" {
		return categorized
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(results), &parsed); err != nil {
		logger.Error().Str("tool", "njsscan").Err(err).Msg("failed to parse results")
		return categorized
	}

	handleSection := func(sectionKey string) {
		section, ok := parsed[sectionKey].(map[string]interface{})
		if !ok {
			return
		}
		for ruleID, rawRule := range section {
			rule, ok := rawRule.(map[string]interface{})
			if !ok {
				continue
			}

			severity := "INFO"
			description := ""
			cwe := []string{}
			if meta, ok := rule["metadata"].(map[string]interface{}); ok {
				if s, ok := meta["severity"].(string); ok {
					severity = njsscanSeverity(s)
				}
				if d, ok := meta["description"].(string); ok {
					description = d
				}
				if c, ok := meta["cwe"].(string); ok && c != "" {
					cwe = append(cwe, strings.SplitN(c, ":", 2)[0])
				}
			}

			files, ok := rule["files"].([]interface{})
			if !ok {
				continue
			}
			for _, rawFile := range files {
				fileMap, ok := rawFile.(map[string]interface{})
				if !ok {
					continue
				}
				filePath, _ := fileMap["file_path"].(string)
				line := 0
				if matchLines, ok := fileMap["match_lines"].([]interface{}); ok && len(matchLines) > 0 {
					if v, ok := matchLines[0].(float64); ok {
						line = int(v)
					}
				}

				finding := map[string]interface{}{
					"path":       strings.Replace(filePath, directory, "", 1),
					"line":       line,
					"message":    description,
					"severity":   severity,
					"check_id":   ruleID,
					"confidence": "NA",
					"likelihood": "NA",
					"cwe":        cwe,
					"owasp":      []string{},
					"endLine":    line,
				}
				categorized[SECURITY_ISSUES] = append(categorized[SECURITY_ISSUES], finding)
			}
		}
	}

	handleSection("nodejs")
	handleSection("templates")

	return categorized
}
