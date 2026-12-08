package httpapi

import (
	"net/http"
	"runtime"
	"runtime/debug"
)

// version handles GET /api/v1/version — build/runtime info for the running
// server, read from the embedded build metadata (no engine dependency). The Go
// runtime version is always present; module version and VCS revision/time are
// included when the binary carries them.
func (h *Handler) version(w http.ResponseWriter, _ *http.Request) {
	info := map[string]string{"go_version": runtime.Version()}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if bi.Main.Path != "" {
			info["module"] = bi.Main.Path
		}
		if bi.Main.Version != "" {
			info["version"] = bi.Main.Version
		}
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				info["revision"] = s.Value
			case "vcs.time":
				info["build_time"] = s.Value
			}
		}
	}
	writeJSON(w, http.StatusOK, info)
}
