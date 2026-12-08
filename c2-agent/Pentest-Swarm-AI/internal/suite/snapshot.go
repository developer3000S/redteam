package suite

import (
	"fmt"
	"time"

	contracts "github.com/Armur-Ai/armur-contracts"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/attackgraph"
)

// SnapshotFromGraph projects Pentest Swarm's attack graph into a
// contracts.AssessmentSnapshot — the shared wire form Akira/Engira consume.
// This is the P2 bridge: the authoritative graph still lives in Swarm today;
// this lets the suite read it through the common vocabulary without coupling to
// Swarm internals. Nothing in Swarm is removed.
func SnapshotFromGraph(g *attackgraph.Graph, objective, revision string) contracts.AssessmentSnapshot {
	snap := contracts.AssessmentSnapshot{
		SnapshotID: fmt.Sprintf("swarm-%d", time.Now().UnixNano()),
		Revision:   revision,
		TakenAt:    time.Now().UTC(),
	}
	for _, n := range g.AllNodes() {
		gn := contracts.GraphNode{ID: n.ID, Type: string(n.Type), Label: n.Label}
		if len(n.Meta) > 0 {
			gn.Meta = n.Meta
		}
		snap.Nodes = append(snap.Nodes, gn)
	}
	// Edge ids include the type so distinct parallel transitions stay distinct,
	// and identical duplicates (e.g. two SSRF findings each wiring the shared
	// cloud-credential capability to the objective) are emitted once — otherwise
	// the snapshot would carry duplicate edge ids and fail contracts.Validate at
	// the consumer. Path steps reference the same ids, so they always resolve.
	seen := map[string]bool{}
	for _, e := range g.Edges() {
		id := edgeID(e)
		if seen[id] {
			continue
		}
		seen[id] = true
		snap.Edges = append(snap.Edges, contracts.GraphEdge{
			ID:             id,
			From:           e.From,
			To:             e.To,
			Kind:           string(e.Type),
			Exploitability: e.Exploitability,
			Verified:       e.Verified,
		})
	}
	if objective != "" {
		if entry, path, prob := g.BestPathToObjective(objective); len(path) > 0 {
			ap := contracts.AttackPath{Objective: objective, Probability: prob, Complete: true}
			_ = entry
			for _, e := range path {
				ap.Steps = append(ap.Steps, contracts.PathStep{
					EdgeID:   edgeID(e),
					Verified: e.Verified,
				})
			}
			snap.Paths = append(snap.Paths, ap)
		}
	}
	return snap
}

// edgeID is the stable wire id for a graph edge: source, target, and type, so
// two distinct parallel transitions keep distinct ids while an exact-duplicate
// edge collapses to one.
func edgeID(e attackgraph.Edge) string {
	return e.From + "->" + e.To + "->" + string(e.Type)
}

// SnapshotEnvelope wraps a snapshot in a Swarm-attributed suite envelope.
func SnapshotEnvelope(g *attackgraph.Graph, objective, revision, version string) (contracts.Envelope, error) {
	return contracts.NewEnvelope(
		contracts.NSPentestSwarm,
		contracts.Producer{Product: "pentest-swarm", Version: version},
		"AssessmentSnapshot",
		SnapshotFromGraph(g, objective, revision),
	)
}
