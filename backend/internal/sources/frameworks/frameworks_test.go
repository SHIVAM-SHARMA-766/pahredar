package frameworks

import "testing"

func TestNormalize80053(t *testing.T) {
	for in, want := range map[string]string{"SA-1": "SA-01", "ac-2(1)": "AC-02(01)", "SR-12": "SR-12", "AC-02(04)": "AC-02(04)", "not-an-id": "not-an-id"} {
		if got := Normalize80053(in); got != want {
			t.Errorf("Normalize80053(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEmbeddedFrameworksLoad(t *testing.T) {
	for _, m := range Registry {
		if m.Kind == "official" && m.ID != "cisa-cpg" {
			continue // fetched from OSCAL
		}
		cs, err := loadEmbedded(m.ID)
		if err != nil {
			t.Fatalf("%s: %v", m.ID, err)
		}
		ids := map[string]bool{}
		for _, c := range cs {
			if ids[c.ID] {
				t.Errorf("%s: duplicate id %s", m.ID, c.ID)
			}
			ids[c.ID] = true
		}
		for _, c := range cs {
			if c.Parent != "" && !ids[c.Parent] {
				t.Errorf("%s: %s has unknown parent %s", m.ID, c.ID, c.Parent)
			}
		}
	}
}
