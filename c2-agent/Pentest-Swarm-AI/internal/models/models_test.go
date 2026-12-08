package models

import "testing"

func TestAllModelsMatchesConstants(t *testing.T) {
	all := AllModels()
	if len(all) != 4 {
		t.Fatalf("expected 4 specialist models, got %d", len(all))
	}
	want := map[string]bool{
		ReconModelName: true, ClassifierModelName: true,
		ExploitModelName: true, ReportModelName: true,
	}
	for _, m := range all {
		if !want[m] {
			t.Errorf("unexpected model %q", m)
		}
		delete(want, m)
	}
	if len(want) != 0 {
		t.Errorf("AllModels missing: %v", want)
	}
}

func TestModelRegistryWellFormed(t *testing.T) {
	reg := ModelRegistry()
	if len(reg) != len(AllModels()) {
		t.Fatalf("registry size %d != AllModels size %d", len(reg), len(AllModels()))
	}
	roles := map[string]bool{}
	for _, m := range reg {
		if m.Name == "" || m.Role == "" || m.BaseModel == "" || m.Description == "" {
			t.Errorf("registry entry has empty field: %+v", m)
		}
		if roles[m.Role] {
			t.Errorf("duplicate role %q in registry", m.Role)
		}
		roles[m.Role] = true
	}
	for _, want := range []string{"recon", "classifier", "exploit", "report"} {
		if !roles[want] {
			t.Errorf("registry missing role %q", want)
		}
	}
}
