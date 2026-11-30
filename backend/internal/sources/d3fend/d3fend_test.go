package d3fend

import "testing"

const sample = `ID,D3FEND Tactic,D3FEND Technique,D3FEND Technique Level 0,D3FEND Technique Level 1,Definition
D3-NM,Model,Network Mapping,,,
D3-PLM,Model,,Physical Link Mapping,,"Physical link mapping models the physical links."
D3-DPLM,Model,,,Direct Physical Link Mapping,"Direct physical link mapping actively probes."
D3-FH,Harden,File Hardening,,,
D3-FE,Harden,,File Encryption,,"File encryption protects data at rest."`

func TestParse(t *testing.T) {
	ts, err := parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 5 {
		t.Fatalf("want 5 techniques, got %d", len(ts))
	}
	by := map[string]Technique{}
	for _, t := range ts {
		by[t.ID] = t
	}
	if b := by["D3-NM"]; !b.IsBranch || b.Parent != "" || b.Tactic != "Model" {
		t.Errorf("branch D3-NM = %+v", b)
	}
	if p := by["D3-PLM"]; p.Parent != "D3-NM" || p.IsBranch || p.Definition == "" {
		t.Errorf("D3-PLM = %+v", p)
	}
	if s := by["D3-DPLM"]; s.Parent != "D3-PLM" {
		t.Errorf("D3-DPLM parent = %q, want D3-PLM", s.Parent)
	}
	// A new tactic resets the parent tracking.
	if fe := by["D3-FE"]; fe.Parent != "D3-FH" || fe.Tactic != "Harden" {
		t.Errorf("D3-FE = %+v", fe)
	}
}
