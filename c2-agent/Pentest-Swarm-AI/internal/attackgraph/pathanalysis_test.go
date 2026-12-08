package attackgraph

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

// finding adds a remediable finding node (one carrying a class), so the
// fix-plan treats it as a root cause rather than a synthetic/derived node.
func finding(g *Graph, id, class, label string) {
	g.AddNode(Node{ID: id, Type: nodeTypeFor(class), Label: label, Meta: map[string]string{"class": class}})
}

// Two entry→objective paths that both funnel through a single choke-point
// finding C. Fixing C should outrank fixing either leaf, and close the whole
// surface on its own.
func buildChoke() *Graph {
	g := New()
	g.AddNode(Node{ID: EntryID, Type: NodeEntry, Label: "attacker"})
	g.AddNode(Node{ID: objectiveID, Type: NodeObjective, Label: "crown jewel"})
	finding(g, "A", "leak", "verbose error leak")
	finding(g, "B", "ssrf", "SSRF in webhook")
	finding(g, "C", "cred", "credential reuse")
	g.AddEdge(Edge{From: EntryID, To: "A", Exploitability: 0.9})
	g.AddEdge(Edge{From: EntryID, To: "B", Exploitability: 0.5})
	g.AddEdge(Edge{From: "A", To: "C", Exploitability: 0.7})
	g.AddEdge(Edge{From: "B", To: "C", Exploitability: 0.4})
	g.AddEdge(Edge{From: "C", To: objectiveID, Exploitability: 0.6})
	return g
}

func TestEnumeratePaths_OrderedAndComplete(t *testing.T) {
	g := buildChoke()
	paths := g.EnumeratePaths(EntryID, objectiveID, 0)
	if len(paths) != 2 {
		t.Fatalf("expected 2 simple paths, got %d", len(paths))
	}
	// highest-probability path first: entry→A→C→obj = 0.9*0.7*0.6 = 0.378
	wantTop := 0.9 * 0.7 * 0.6
	if math.Abs(paths[0].Prob-wantTop) > 1e-9 {
		t.Errorf("top path prob = %v, want %v", paths[0].Prob, wantTop)
	}
	if paths[0].Prob < paths[1].Prob {
		t.Error("paths not sorted by descending probability")
	}
	if !paths[0].Contains("C") || !paths[1].Contains("C") {
		t.Error("both paths must cross the choke point C")
	}
}

func TestFixPlan_ChokePointOutranksLeaves(t *testing.T) {
	g := buildChoke()
	plan := g.FixPlanToObjective(objectiveID, 0)

	if plan.TotalPaths != 2 {
		t.Fatalf("TotalPaths = %d, want 2", plan.TotalPaths)
	}
	if len(plan.PerFinding) != 3 {
		t.Fatalf("expected 3 remediable findings, got %d", len(plan.PerFinding))
	}
	top := plan.PerFinding[0]
	if top.NodeID != "C" {
		t.Errorf("highest-leverage fix = %q, want the choke point C", top.NodeID)
	}
	if top.PathsCut != 2 || math.Abs(top.FractionCut-1.0) > 1e-9 {
		t.Errorf("C should cut both paths (100%%), got PathsCut=%d FractionCut=%v", top.PathsCut, top.FractionCut)
	}
	if top.ProbAfter != 0 {
		t.Errorf("fixing the choke point should close the surface, ProbAfter=%v", top.ProbAfter)
	}
	// Leaf A cuts only its own path; the B→C→obj path survives it.
	var a FixImpact
	for _, fi := range plan.PerFinding {
		if fi.NodeID == "A" {
			a = fi
		}
	}
	if a.PathsCut != 1 {
		t.Errorf("leaf A PathsCut = %d, want 1", a.PathsCut)
	}
	wantSurvivor := 0.5 * 0.4 * 0.6 // entry→B→C→obj
	if math.Abs(a.ProbAfter-wantSurvivor) > 1e-9 {
		t.Errorf("after fixing A, best survivor prob = %v, want %v", a.ProbAfter, wantSurvivor)
	}
}

func TestFixPlan_MinimalSetClosesSurface(t *testing.T) {
	g := buildChoke()
	plan := g.FixPlanToObjective(objectiveID, 0)
	if !plan.ClosesAll {
		t.Fatal("minimal set should close every path")
	}
	if len(plan.MinimalSet) != 1 || plan.MinimalSet[0].NodeID != "C" {
		t.Fatalf("minimal set should be exactly [C], got %+v", plan.MinimalSet)
	}
}

// Two independent single-finding paths: no shared choke point, so the minimal
// set must contain both findings to close the surface.
func TestFixPlan_IndependentPathsNeedBothFixes(t *testing.T) {
	g := New()
	g.AddNode(Node{ID: EntryID, Type: NodeEntry, Label: "attacker"})
	g.AddNode(Node{ID: objectiveID, Type: NodeObjective, Label: "crown jewel"})
	finding(g, "X", "rce", "deserialization RCE")
	finding(g, "Y", "privesc", "BFLA to admin")
	g.AddEdge(Edge{From: EntryID, To: "X", Exploitability: 0.8})
	g.AddEdge(Edge{From: "X", To: objectiveID, Exploitability: 0.9})
	g.AddEdge(Edge{From: EntryID, To: "Y", Exploitability: 0.6})
	g.AddEdge(Edge{From: "Y", To: objectiveID, Exploitability: 0.7})

	plan := g.FixPlanToObjective(objectiveID, 0)
	if plan.TotalPaths != 2 {
		t.Fatalf("TotalPaths = %d, want 2", plan.TotalPaths)
	}
	if !plan.ClosesAll || len(plan.MinimalSet) != 2 {
		t.Fatalf("expected a 2-fix minimal set that closes all, got closesAll=%v set=%d", plan.ClosesAll, len(plan.MinimalSet))
	}
}

// A path that reaches the objective through no remediable node can't be closed
// by any fix — ClosesAll must be false and the plan must not loop forever.
func TestFixPlan_UncloseableDirectPath(t *testing.T) {
	g := New()
	g.AddNode(Node{ID: EntryID, Type: NodeEntry, Label: "attacker"})
	g.AddNode(Node{ID: objectiveID, Type: NodeObjective, Label: "crown jewel"})
	// direct entry→objective edge, no finding node in between
	g.AddEdge(Edge{From: EntryID, To: objectiveID, Exploitability: 0.3})
	finding(g, "Z", "bola", "IDOR")
	g.AddEdge(Edge{From: EntryID, To: "Z", Exploitability: 0.5})
	g.AddEdge(Edge{From: "Z", To: objectiveID, Exploitability: 0.5})

	plan := g.FixPlanToObjective(objectiveID, 0)
	if plan.TotalPaths != 2 {
		t.Fatalf("TotalPaths = %d, want 2", plan.TotalPaths)
	}
	if plan.ClosesAll {
		t.Error("a direct entry→objective path has no remediable node; ClosesAll must be false")
	}
}

func TestToJSON_CarriesFixPlanAndChokeAnnotations(t *testing.T) {
	g := buildChoke()
	var gj GraphJSON
	if err := json.Unmarshal(g.ToJSON(), &gj); err != nil {
		t.Fatalf("ToJSON produced invalid JSON: %v", err)
	}
	if gj.FixPlan == nil {
		t.Fatal("expected a fix_plan in the graph JSON")
	}
	if gj.FixPlan.TotalPaths != 2 || !gj.FixPlan.ClosesAll {
		t.Errorf("fix_plan totals off: %+v", gj.FixPlan)
	}
	if len(gj.FixPlan.MinimalSet) != 1 || gj.FixPlan.MinimalSet[0].NodeID != "C" {
		t.Errorf("minimal_set should be [C], got %+v", gj.FixPlan.MinimalSet)
	}
	// The choke-point node C must be annotated rank 1 and in the minimal set.
	var c nodeJSON
	for _, n := range gj.Nodes {
		if n.ID == "C" {
			c = n
		}
	}
	if c.FixRank != 1 || !c.InMinimalSet || c.PathsCut != 2 {
		t.Errorf("choke node C annotations off: %+v", c)
	}
}

func TestStepFallbacks_OffersBackupRoutesToObjective(t *testing.T) {
	// entry has two routes into the choke point C (via A at 0.9, via B at 0.5).
	// The best path goes entry→A→C→objective; at the first step, entry→B is a
	// fallback that still reaches the objective.
	g := buildChoke()
	path, _ := g.ShortestPath(EntryID, objectiveID)
	if len(path) == 0 {
		t.Fatal("expected a path")
	}
	fb := g.StepFallbacks(path, objectiveID)
	if len(fb) != len(path) {
		t.Fatalf("fallbacks length %d != path length %d", len(fb), len(path))
	}
	// First step is entry→A; its fallback should be entry→B (reaches C→objective).
	if path[0].From != EntryID {
		t.Fatalf("unexpected first step %+v", path[0])
	}
	found := false
	for _, alt := range fb[0] {
		if alt.To == "B" {
			found = true
		}
		if alt.To == path[0].To {
			t.Error("the chosen edge must not appear as its own fallback")
		}
	}
	if !found {
		t.Errorf("expected entry→B as a fallback for the first step, got %+v", fb[0])
	}
}

func TestStepFallbacks_NoDeadEndAlternatives(t *testing.T) {
	// entry→A→objective is the path. entry also has an edge to a dead-end node D
	// that never reaches the objective — it must NOT be offered as a fallback.
	g := New()
	g.AddNode(Node{ID: EntryID, Type: NodeEntry, Label: "attacker"})
	g.AddNode(Node{ID: objectiveID, Type: NodeObjective, Label: "jewel"})
	finding(g, "A", "rce", "RCE")
	finding(g, "D", "recon", "dead end")
	g.AddEdge(Edge{From: EntryID, To: "A", Exploitability: 0.8})
	g.AddEdge(Edge{From: "A", To: objectiveID, Exploitability: 0.9})
	g.AddEdge(Edge{From: EntryID, To: "D", Exploitability: 0.7}) // D reaches nothing

	path, _ := g.ShortestPath(EntryID, objectiveID)
	fb := g.StepFallbacks(path, objectiveID)
	for _, alt := range fb[0] {
		if alt.To == "D" {
			t.Errorf("dead-end node D must not be a fallback: %+v", fb[0])
		}
	}
}

func TestRenderHTML_RingsTheMinimalFixSet(t *testing.T) {
	g := buildChoke()
	html := string(g.RenderHTML("demo"))
	if !strings.Contains(html, "fix plan:") {
		t.Error("attack map should carry a fix-plan header note")
	}
	if !strings.Contains(html, ">FIX<") {
		t.Error("attack map should ring the minimal fix set with a FIX badge")
	}
}

func TestEnumeratePaths_MissingEndpoints(t *testing.T) {
	g := buildChoke()
	if got := g.EnumeratePaths(EntryID, "nope", 0); got != nil {
		t.Errorf("missing target should yield nil, got %v", got)
	}
	if got := g.EnumeratePaths("nope", objectiveID, 0); got != nil {
		t.Errorf("missing source should yield nil, got %v", got)
	}
}

// BuildFromFindings graphs should feed the fix plan without special-casing.
func TestFixPlan_OverBuiltGraph(t *testing.T) {
	g := buildChoke()
	plan := g.FixPlanToObjective("", 0) // empty objective defaults to objectiveID
	if plan.Objective != objectiveID {
		t.Errorf("empty objective should default to %q, got %q", objectiveID, plan.Objective)
	}
	if plan.TotalPaths == 0 {
		t.Error("expected paths over the demo graph")
	}
}
