// Package suite adapts Armur-suite contract records (github.com/Armur-Ai/
// armur-contracts) into Pentest Swarm's internal types, so evidence produced by
// the other products (Hayagriva discovery, Akira actions/paths, ...) can be
// consumed through the existing seams without coupling the swarm core to any
// peer's implementation.
//
// This is the P1 consumption seam: a Hayagriva DiscoveryBundle becomes a
// ctxpack.Pack, which SeedImported already warm-starts onto the blackboard —
// the same path as `--context`. The in-tree ReconAgent remains as a fallback
// until Hayagriva reaches parity; nothing here removes it.
package suite

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	contracts "github.com/Armur-Ai/armur-contracts"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/ctxpack"
)

// DiscoveryBundleToPack converts a contracts.DiscoveryBundle into the
// ctxpack.Pack the swarm already knows how to seed. Endpoints/hosts/services
// become Pack endpoints; technologies + coverage gaps go into the brief.
// Discovery emits no findings (scanner claims are not confirmed findings), so
// Pack.Findings stays empty.
func DiscoveryBundleToPack(b contracts.DiscoveryBundle) *ctxpack.Pack {
	p := &ctxpack.Pack{}
	seen := map[string]bool{}
	var techs []string
	for _, o := range b.Components {
		switch o.Kind {
		case "endpoint", "host", "service":
			if o.Value != "" && !seen[o.Value] {
				seen[o.Value] = true
				p.Endpoints = append(p.Endpoints, o.Value)
			}
		case "technology":
			techs = append(techs, o.Value)
		}
	}
	for _, c := range b.Collectors {
		p.Sources = append(p.Sources, c.Name)
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "Imported discovery from Hayagriva (bundle %s): %d endpoints/hosts/services",
		b.BundleID, len(p.Endpoints))
	if len(techs) > 0 {
		fmt.Fprintf(&sb, "; technologies: %s", strings.Join(dedup(techs), ", "))
	}
	for _, lim := range b.Limits {
		fmt.Fprintf(&sb, "\n(coverage gap: %s)", lim)
	}
	p.Brief = sb.String()
	return p
}

// EnvelopeToPack decodes a DiscoveryBundle envelope and converts it. It returns
// an error for a non-DiscoveryBundle kind rather than guessing.
func EnvelopeToPack(env contracts.Envelope) (*ctxpack.Pack, error) {
	// Reject a producer whose schema major we can't decode, rather than
	// mis-reading its payload. Same-major (incl. a newer minor) is accepted.
	if _, err := contracts.CheckEnvelope(env); err != nil {
		return nil, fmt.Errorf("suite: incompatible discovery envelope: %w", err)
	}
	if env.Kind != "DiscoveryBundle" {
		return nil, fmt.Errorf("suite: expected DiscoveryBundle envelope, got %q", env.Kind)
	}
	var b contracts.DiscoveryBundle
	if err := env.Decode(&b); err != nil {
		return nil, fmt.Errorf("suite: decode DiscoveryBundle: %w", err)
	}
	// Reject a structurally malformed bundle (missing values, dup refs) before
	// seeding the blackboard from it — a bad import must not silently warm-start
	// the swarm with garbage endpoints.
	if err := b.Validate(); err != nil {
		return nil, fmt.Errorf("suite: %w", err)
	}
	return DiscoveryBundleToPack(b), nil
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// LoadDiscoveryFile reads a Hayagriva DiscoveryBundle envelope (JSON) from disk
// and converts it to a ctxpack.Pack ready for SeedImported. The file is the
// output of `hayagriva discover` (a versioned Envelope of kind DiscoveryBundle).
func LoadDiscoveryFile(path string) (*ctxpack.Pack, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var env contracts.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("suite: parse discovery envelope %s: %w", path, err)
	}
	return EnvelopeToPack(env)
}

// MergePacks folds src into dst (endpoints de-duplicated, sources appended,
// briefs concatenated). If dst is nil it returns src. Used to combine
// --discovery evidence with --context material.
func MergePacks(dst, src *ctxpack.Pack) *ctxpack.Pack {
	if src == nil {
		return dst
	}
	if dst == nil {
		return src
	}
	seen := map[string]bool{}
	for _, e := range dst.Endpoints {
		seen[e] = true
	}
	for _, e := range src.Endpoints {
		if !seen[e] {
			seen[e] = true
			dst.Endpoints = append(dst.Endpoints, e)
		}
	}
	dst.Findings = append(dst.Findings, src.Findings...)
	dst.Sources = append(dst.Sources, src.Sources...)
	if src.Brief != "" {
		if dst.Brief != "" {
			dst.Brief += "\n"
		}
		dst.Brief += src.Brief
	}
	return dst
}
