package attackgraph

import "sort"

// Path is a simple (cycle-free) attack path. Nodes is the ordered node ids it
// visits (len(Edges)+1 of them); Prob is the product of edge exploitabilities —
// the planner's success-likelihood for the whole path.
type Path struct {
	Nodes []string
	Edges []Edge
	Prob  float64
}

// Contains reports whether the path runs through node id.
func (p Path) Contains(id string) bool {
	for _, n := range p.Nodes {
		if n == id {
			return true
		}
	}
	return false
}

const (
	// defaultPathLimit caps how many paths EnumeratePaths returns when the
	// caller passes limit <= 0.
	defaultPathLimit = 256
	// pathExpansionBudget bounds total DFS edge expansions so a dense graph
	// can't blow up. Hitting it just means the returned set is a
	// highest-probability-first sample rather than exhaustive.
	pathExpansionBudget = 200000
)

// EnumeratePaths returns the simple paths from `from` to `to`, highest success
// probability first, capped at `limit` (<= 0 uses a sane default). It never
// revisits a node within a single path, and bounds total work so a dense graph
// stays responsive. from/to must exist, else it returns nil.
func (g *Graph) EnumeratePaths(from, to string, limit int) []Path {
	if limit <= 0 {
		limit = defaultPathLimit
	}
	if _, ok := g.nodes[from]; !ok {
		return nil
	}
	if _, ok := g.nodes[to]; !ok {
		return nil
	}

	var out []Path
	onPath := map[string]bool{from: true}
	nodes := []string{from}
	var edges []Edge
	budget := pathExpansionBudget

	var dfs func(u string, prob float64)
	dfs = func(u string, prob float64) {
		if budget <= 0 {
			return
		}
		if u == to {
			out = append(out, Path{
				Nodes: append([]string(nil), nodes...),
				Edges: append([]Edge(nil), edges...),
				Prob:  prob,
			})
			return
		}
		// Expand higher-exploitability edges first so, if the budget is hit,
		// what we kept is the high-likelihood frontier.
		adj := append([]Edge(nil), g.adj[u]...)
		sort.SliceStable(adj, func(i, j int) bool { return adj[i].Exploitability > adj[j].Exploitability })
		for _, e := range adj {
			budget--
			if budget <= 0 {
				return
			}
			if onPath[e.To] {
				continue
			}
			onPath[e.To] = true
			nodes = append(nodes, e.To)
			edges = append(edges, e)
			dfs(e.To, prob*e.Exploitability)
			edges = edges[:len(edges)-1]
			nodes = nodes[:len(nodes)-1]
			delete(onPath, e.To)
		}
	}
	dfs(from, 1)

	sort.SliceStable(out, func(i, j int) bool { return out[i].Prob > out[j].Prob })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// nodesThatReach returns the set of node ids from which `to` is reachable
// (reverse BFS over directed edges). `to` itself is included. Used to tell
// whether an alternative next-hop still leads to the objective.
func (g *Graph) nodesThatReach(to string) map[string]bool {
	rev := map[string][]string{}
	for u, es := range g.adj {
		for _, e := range es {
			rev[e.To] = append(rev[e.To], u)
		}
	}
	seen := map[string]bool{to: true}
	q := []string{to}
	for len(q) > 0 {
		n := q[0]
		q = q[1:]
		for _, p := range rev[n] {
			if !seen[p] {
				seen[p] = true
				q = append(q, p)
			}
		}
	}
	return seen
}

// StepFallbacks returns, for each step edge of `path`, the alternative edges
// leaving the same source node that STILL reach `objective` — the backup routes
// a planner can swap in when the primary step fails verification, instead of
// abandoning the whole path. The chosen edge is excluded; each step's
// alternatives are sorted by descending exploitability. objective defaults to
// the built-graph objective.
func (g *Graph) StepFallbacks(path []Edge, objective string) [][]Edge {
	if objective == "" {
		objective = objectiveID
	}
	reach := g.nodesThatReach(objective)
	out := make([][]Edge, len(path))
	for i, step := range path {
		chosen := edgeKey(step)
		var alts []Edge
		for _, e := range g.adj[step.From] {
			if edgeKey(e) == chosen || e.To == step.From {
				continue // the chosen edge, or a self-loop
			}
			if reach[e.To] {
				alts = append(alts, e)
			}
		}
		sort.SliceStable(alts, func(a, b int) bool { return alts[a].Exploitability > alts[b].Exploitability })
		out[i] = alts
	}
	return out
}

// FixImpact scores one remediable finding by its leverage over the attack
// surface: how many of the current entry→objective paths run through it, and
// what the best surviving path looks like once it is fixed.
type FixImpact struct {
	NodeID      string  // the finding node id
	Label       string  // human label (the finding title)
	Class       string  // attack class (bola/rce/ssrf/…)
	PathsCut    int     // entry→objective paths this fix neutralizes
	PathsTotal  int     // paths that existed before any fix
	FractionCut float64 // PathsCut / PathsTotal, in [0,1]
	ProbBefore  float64 // best-path success probability before the fix
	ProbAfter   float64 // best surviving-path probability after the fix (0 = closed)
}

// FixPlan ranks single-finding fixes by paths neutralized and computes a greedy
// minimal set of fixes that closes every entry→objective path — the
// "fix these N findings → close X% of proven paths" view. Ranking is by paths
// cut, NOT by CVSS count: a low-CVSS choke point that every path crosses
// outranks a high-CVSS leaf that nothing depends on.
type FixPlan struct {
	Objective  string      // objective node id the plan is computed toward
	TotalPaths int         // number of entry→objective paths before any fix
	BestProb   float64     // best-path success probability before any fix
	PerFinding []FixImpact // every remediable finding, ranked by PathsCut desc
	MinimalSet []FixImpact // greedy cover: fix these, in order, to close the surface
	ClosesAll  bool        // whether MinimalSet closes every path
}

// FixPlanToObjective enumerates the entry→objective paths and ranks the
// findings by how many of those paths each one's remediation would neutralize,
// then greedily selects a minimal set of fixes that closes the whole surface.
// A "finding" is any node carrying a class (Meta["class"]); synthetic entry,
// objective, and derived capability nodes are not themselves remediable.
// objective defaults to the built-graph objective; pathLimit <= 0 uses the
// default cap.
func (g *Graph) FixPlanToObjective(objective string, pathLimit int) FixPlan {
	if objective == "" {
		objective = objectiveID
	}
	paths := g.EnumeratePaths(EntryID, objective, pathLimit)
	plan := FixPlan{Objective: objective, TotalPaths: len(paths)}
	if len(paths) == 0 {
		return plan
	}
	plan.BestProb = paths[0].Prob

	// For each remediable finding, the set of path indices it sits on.
	hit := map[string][]int{}
	for i, p := range paths {
		for _, nid := range p.Nodes {
			n := g.nodes[nid]
			if n == nil || n.Meta["class"] == "" {
				continue
			}
			hit[nid] = append(hit[nid], i)
		}
	}

	for nid, idxs := range hit {
		n := g.nodes[nid]
		fi := FixImpact{
			NodeID:      nid,
			Label:       n.Label,
			Class:       n.Meta["class"],
			PathsCut:    len(idxs),
			PathsTotal:  len(paths),
			FractionCut: float64(len(idxs)) / float64(len(paths)),
		}
		fi.ProbBefore = plan.BestProb
		// Best probability among paths this fix does NOT cut.
		cut := map[int]bool{}
		for _, i := range idxs {
			cut[i] = true
		}
		for i, p := range paths {
			if !cut[i] && p.Prob > fi.ProbAfter {
				fi.ProbAfter = p.Prob
			}
		}
		plan.PerFinding = append(plan.PerFinding, fi)
	}
	sort.SliceStable(plan.PerFinding, func(i, j int) bool {
		a, b := plan.PerFinding[i], plan.PerFinding[j]
		if a.PathsCut != b.PathsCut {
			return a.PathsCut > b.PathsCut
		}
		if a.ProbBefore != b.ProbBefore {
			// a smaller surviving best-prob (more damage done) ranks higher
			return a.ProbAfter < b.ProbAfter
		}
		return a.Label < b.Label
	})

	// Greedy set cover: repeatedly fix whichever finding closes the most still-
	// open paths, until none remain (or no finding covers any — a path with no
	// remediable node, which BuildFromFindings never produces but a hand-built
	// graph could).
	open := make(map[int]bool, len(paths))
	for i := range paths {
		open[i] = true
	}
	used := map[string]bool{}
	for len(open) > 0 {
		bestNode, bestCover := "", 0
		for nid, idxs := range hit {
			if used[nid] {
				continue
			}
			cover := 0
			for _, i := range idxs {
				if open[i] {
					cover++
				}
			}
			if cover > bestCover || (cover == bestCover && cover > 0 && (bestNode == "" || nid < bestNode)) {
				bestNode, bestCover = nid, cover
			}
		}
		if bestNode == "" || bestCover == 0 {
			break
		}
		used[bestNode] = true
		for _, i := range hit[bestNode] {
			delete(open, i)
		}
		n := g.nodes[bestNode]
		plan.MinimalSet = append(plan.MinimalSet, FixImpact{
			NodeID:      bestNode,
			Label:       n.Label,
			Class:       n.Meta["class"],
			PathsCut:    bestCover,
			PathsTotal:  len(paths),
			FractionCut: float64(bestCover) / float64(len(paths)),
		})
	}
	plan.ClosesAll = len(open) == 0
	return plan
}
