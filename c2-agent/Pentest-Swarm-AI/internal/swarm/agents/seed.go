// Package agents contains the swarm adapters that bridge the existing
// specialist agents (recon, classifier, exploit, report) into the
// blackboard + scheduler model. Each adapter implements swarm.Agent.
package agents

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/google/uuid"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/ctxpack"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/swarm/blackboard"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/swarm/tuning"
)

// Seed writes the initial TARGET_REGISTERED finding that kicks the swarm off.
// Without a seed there is nothing on the board, so no trigger fires.
//
// Pheromone values come from tun — pass nil to get the baked-in defaults.
func Seed(ctx context.Context, board blackboard.Board, campaignID uuid.UUID, target, objective string, tun *tuning.Settings) error {
	if tun == nil {
		tun = tuning.Default()
	}
	data, _ := json.Marshal(map[string]any{
		"target":    target,
		"objective": objective,
	})
	base, half := tun.Lookup(blackboard.TypeTargetRegistered)
	_, err := board.Write(ctx, blackboard.Finding{
		CampaignID:    campaignID,
		AgentName:     "engine",
		Type:          blackboard.TypeTargetRegistered,
		Target:        target,
		Data:          data,
		PheromoneBase: base,
		HalfLifeSec:   half,
	})
	return err
}

// SeedImported warm-starts the blackboard from an operator-supplied context
// pack (CTX-2): imported endpoints become HTTP_ENDPOINT findings — so the swarm
// attacks them instead of re-discovering — and imported prior findings become
// classified findings it can chain and re-prove. Returns how many of each were
// written. Best-effort: individual write failures are skipped.
func SeedImported(ctx context.Context, board blackboard.Board, campaignID uuid.UUID, target string, pack *ctxpack.Pack, tun *tuning.Settings) (endpoints, findings int) {
	if pack == nil {
		return 0, 0
	}
	if tun == nil {
		tun = tuning.Default()
	}
	base, half := tun.Lookup(blackboard.TypeHTTPEndpoint)
	for _, ep := range pack.Endpoints {
		data, _ := json.Marshal(map[string]any{"url": ep, "source": "imported-context"})
		if _, err := board.Write(ctx, blackboard.Finding{
			CampaignID:    campaignID,
			AgentName:     "context",
			Type:          blackboard.TypeHTTPEndpoint,
			Target:        ep,
			Data:          data,
			PheromoneBase: base,
			HalfLifeSec:   half,
		}); err == nil {
			endpoints++
		}
	}
	for _, f := range pack.Findings {
		sev := pipeline.Severity(strings.ToLower(strings.TrimSpace(f.Severity)))
		if sev == "" {
			sev = pipeline.SeverityMedium
		}
		cf := pipeline.ClassifiedFinding{
			ID:             uuid.New(),
			CampaignID:     campaignID,
			Title:          f.Title,
			Description:    f.Detail,
			Severity:       sev,
			Confidence:     pipeline.ConfidenceUnverified,
			AttackCategory: "imported",
			Target:         target,
		}
		pher, hl := pheromoneForSeverity(sev)
		data, _ := json.Marshal(cf)
		if _, err := board.Write(ctx, blackboard.Finding{
			CampaignID:    campaignID,
			AgentName:     "context",
			Type:          blackboard.TypeMisconfig,
			Target:        target,
			Data:          data,
			PheromoneBase: pher,
			HalfLifeSec:   hl,
		}); err == nil {
			findings++
		}
	}
	return endpoints, findings
}
