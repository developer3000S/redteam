package agents

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	classifierpkg "github.com/Armur-Ai/Pentest-Swarm-AI/internal/agent/classifier"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/swarm/blackboard"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/swarm/quality"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/swarm/verify"
)

// ClassifierAgent triggers on raw recon findings and publishes CVE_MATCH /
// MISCONFIGURATION findings back to the blackboard. One-at-a-time processing
// is simple and lets high-pheromone findings get an LLM call immediately;
// the existing fpFilter still drops obvious noise before hitting the model.
type ClassifierAgent struct {
	classifier *classifierpkg.ClassifierAgent
	campaignID uuid.UUID
	parallel   int
	corr       *verify.Corroborator // optional active corroboration at the handoff
}

// NewClassifierAgent wraps the existing classifier for the swarm.
func NewClassifierAgent(inner *classifierpkg.ClassifierAgent, campaignID uuid.UUID, parallel int) *ClassifierAgent {
	if parallel <= 0 {
		parallel = 3
	}
	return &ClassifierAgent{classifier: inner, campaignID: campaignID, parallel: parallel}
}

// WithCorroborator enables the active corroboration layer: before a classified
// finding is written for the exploit agent to consume, it is corroborated (for
// free against the board, or — for a high-stakes uncorroborated cheap-model
// judgment — by a bounded paid verification). Rejected phantoms are dropped;
// corroborated findings are promoted. Nil-safe: without it, only the passive
// tier gate applies.
func (a *ClassifierAgent) WithCorroborator(c *verify.Corroborator) *ClassifierAgent {
	a.corr = c
	return a
}

// Name implements swarm.Agent.
func (a *ClassifierAgent) Name() string { return "classifier" }

// Trigger implements swarm.Agent.
func (a *ClassifierAgent) Trigger() blackboard.Predicate {
	return blackboard.Predicate{
		Types: []blackboard.FindingType{
			blackboard.TypeSubdomain,
			blackboard.TypePortOpen,
			blackboard.TypeService,
			// NOTE: HTTP_ENDPOINT and TECHNOLOGY are deliberately NOT classified.
			// They are attack-surface context, not vulnerabilities — classifying
			// every crawled URL (styles.css, main.js) or tech fingerprint turned
			// the report into raw-JSON noise. Real vulnerabilities now come from
			// the recon agent's tool-vuln extraction (nuclei/dalfox/sqlmap/nikto),
			// written directly as report-ready findings.
		},
		// Don't spend LLM on findings whose recency has already decayed.
		MinPheromone: 0.2,
	}
}

// MaxConcurrency implements swarm.Agent.
func (a *ClassifierAgent) MaxConcurrency() int { return a.parallel }

// Handle classifies a single finding and publishes any CVE matches.
func (a *ClassifierAgent) Handle(ctx context.Context, f blackboard.Finding, board blackboard.Board) error {
	raw := pipeline.RawFinding{
		ID:           uuid.New(),
		CampaignID:   a.campaignID,
		Source:       f.AgentName,
		Type:         string(f.Type),
		Target:       f.Target,
		Detail:       string(f.Data),
		DiscoveredAt: f.CreatedAt,
	}

	set, err := a.classifier.Classify(ctx, a.campaignID, []pipeline.RawFinding{raw})
	if err != nil {
		return fmt.Errorf("classify: %w", err)
	}

	for _, c := range set.Findings {
		// Pheromone follows severity: critical findings stay hot longer.
		pheromone, halfLife := pheromoneForSeverity(c.Severity)
		model := a.classifier.ModelName()
		// Passive layer: classification is a model *judgment*, so discount its
		// initial weight by the reliability of the model that produced it. A
		// cheap model's guess starts lower and must be corroborated (or decays
		// below the exploit agent's gate) before it can poison a stronger
		// downstream reasoner's context.
		pheromone = quality.GatedPheromone(pheromone, model, true)

		t := blackboard.TypeCVEMatch
		if len(c.CVEIDs) == 0 {
			t = blackboard.TypeMisconfig
		}

		// Active layer: corroborate the judgment at the handoff. Free where
		// possible (a tool result or independent signals), a bounded paid
		// verification only for a high-stakes uncorroborated cheap-model claim.
		// A rejected phantom is dropped before the exploit agent sees it.
		if a.corr != nil {
			dec, w, proof := a.corr.DecideWithProof(ctx, verify.Candidate{
				Target:    c.Target,
				Type:      t,
				Severity:  c.Severity,
				Detail:    c.Title,
				Model:     model,
				Pheromone: pheromone,
			}, verify.NewBoardEvidence(board))
			if dec == verify.Reject {
				continue
			}
			pheromone = w
			// An external oracle proved it: stamp VERIFIED + receipt so the
			// attack graph weights this edge at 1.0 and the report trusts it
			// over the model's own confidence. Rides through Finding.Data.
			if proof.Proven() {
				c.Verified = true
				c.VerifiedBy = proof.Oracle + ": " + proof.Receipt
			}
		}

		data, _ := json.Marshal(c)
		_, _ = board.Write(ctx, blackboard.Finding{
			CampaignID:    a.campaignID,
			AgentName:     a.Name(),
			Type:          t,
			Target:        c.Target,
			Data:          data,
			PheromoneBase: pheromone,
			HalfLifeSec:   halfLife,
		})
	}
	return nil
}

// pheromoneForSeverity returns an initial pheromone and half-life appropriate
// to the finding's severity — critical findings stay attractive to the exploit
// agent for hours; low findings decay inside an hour.
func pheromoneForSeverity(s pipeline.Severity) (base float64, halfLifeSec int) {
	switch s {
	case pipeline.SeverityCritical:
		return 1.0, int((6 * time.Hour).Seconds())
	case pipeline.SeverityHigh:
		return 0.9, int((3 * time.Hour).Seconds())
	case pipeline.SeverityMedium:
		return 0.6, int((1 * time.Hour).Seconds())
	case pipeline.SeverityLow:
		return 0.4, int((30 * time.Minute).Seconds())
	default:
		return 0.2, int((10 * time.Minute).Seconds())
	}
}
