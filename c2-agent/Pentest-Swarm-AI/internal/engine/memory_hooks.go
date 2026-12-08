package engine

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/memory"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/pipeline"
	"github.com/Armur-Ai/Pentest-Swarm-AI/internal/swarm/blackboard"
)

// Cross-campaign memory (MEM-1): recall prior learnings at the start of a run
// and capture what worked at the end, persisted to disk so the swarm actually
// gets better on a target it has seen before.

// targetHost strips scheme/path from a target, returning host[:port].
func targetHost(target string) string {
	s := target
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?"); i >= 0 {
		s = s[:i]
	}
	return strings.ToLower(strings.TrimSpace(s))
}

// memoryKeywords builds recall keywords from a target (its host + host tokens).
func memoryKeywords(target string) []string {
	host := targetHost(target)
	kws := []string{}
	if host != "" {
		kws = append(kws, host)
	}
	for _, tok := range strings.FieldsFunc(host, func(r rune) bool { return r == '.' || r == ':' || r == '-' }) {
		if len(tok) > 2 {
			kws = append(kws, tok)
		}
	}
	return kws
}

// recallMemoryBrief loads the on-disk memory store and returns a prompt brief of
// learnings relevant to target, or "" when there's nothing to say.
func recallMemoryBrief(target string) string {
	store := memory.NewMemoryStore()
	if store.Load(memory.DefaultPath()) != nil || store.Count() == 0 {
		return ""
	}
	rel := store.RecallRelevant(memoryKeywords(target))
	if len(rel) == 0 {
		return ""
	}
	return memory.FormatForPrompt(rel)
}

// captureMemory records what worked this campaign — proven/attempted exploit
// chains and the finding categories that landed — keyed to the target host, and
// merges it onto the persisted store. Best-effort; never blocks a run.
func captureMemory(ctx context.Context, board blackboard.Board, target string) {
	if board == nil {
		return
	}
	store := memory.NewMemoryStore()
	path := memory.DefaultPath()
	_ = store.Load(path)
	host := targetHost(target)

	if chains, err := board.Query(ctx, blackboard.Predicate{
		Types: []blackboard.FindingType{blackboard.TypeExploitChain}, Limit: 200,
	}); err == nil {
		for _, f := range chains {
			var wire pipeline.ExploitChainWire
			if json.Unmarshal(f.Data, &wire) != nil || strings.TrimSpace(wire.Name) == "" {
				continue
			}
			store.Remember(memory.MemoryEntry{
				Category:   "attack_chain",
				Pattern:    host + " :: chain: " + wire.Name,
				Confidence: 0.7,
			})
		}
	}
	if finds, err := board.Query(ctx, blackboard.Predicate{
		Types: []blackboard.FindingType{blackboard.TypeMisconfig, blackboard.TypeCVEMatch}, Limit: 500,
	}); err == nil {
		for _, f := range finds {
			var cf pipeline.ClassifiedFinding
			if json.Unmarshal(f.Data, &cf) != nil || cf.AttackCategory == "" {
				continue
			}
			conf := 0.5
			if cf.Verified {
				conf = 0.9
			}
			store.Remember(memory.MemoryEntry{
				Category:   "attack_chain",
				Pattern:    host + " :: " + cf.AttackCategory,
				Confidence: conf,
			})
		}
	}
	_ = store.Persist(path)
}
