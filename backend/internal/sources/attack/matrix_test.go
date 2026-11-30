package attack

import (
	"encoding/json"
	"testing"
)

func TestParseMatrix(t *testing.T) {
	bundle := `{"objects":[
	  {"type":"x-mitre-matrix","id":"matrix--1","tactic_refs":["tactic--exec","tactic--ia"]},
	  {"type":"x-mitre-tactic","id":"tactic--ia","name":"Initial Access","x_mitre_shortname":"initial-access","description":"Get in.","external_references":[{"source_name":"mitre-attack","external_id":"TA0001","url":"https://attack.mitre.org/tactics/TA0001"}]},
	  {"type":"x-mitre-tactic","id":"tactic--exec","name":"Execution","x_mitre_shortname":"execution","external_references":[{"source_name":"mitre-attack","external_id":"TA0002"}]},
	  {"type":"attack-pattern","id":"attack-pattern--t1059","name":"Command and Scripting Interpreter","description":"Run commands.","x_mitre_detection":"Monitor command execution.","x_mitre_platforms":["Windows","Linux"],"kill_chain_phases":[{"kill_chain_name":"mitre-attack","phase_name":"execution"}],"external_references":[{"source_name":"mitre-attack","external_id":"T1059","url":"https://attack.mitre.org/techniques/T1059"}]},
	  {"type":"attack-pattern","id":"attack-pattern--t1059-001","name":"PowerShell","x_mitre_is_subtechnique":true,"kill_chain_phases":[{"kill_chain_name":"mitre-attack","phase_name":"execution"}],"external_references":[{"source_name":"mitre-attack","external_id":"T1059.001"}]},
	  {"type":"attack-pattern","id":"attack-pattern--dep","name":"Deprecated","x_mitre_deprecated":true,"external_references":[{"source_name":"mitre-attack","external_id":"T9999"}]},
	  {"type":"course-of-action","id":"course-of-action--m1","name":"Execution Prevention","description":"Block risky execution.","external_references":[{"source_name":"mitre-attack","external_id":"M1038"}]},
	  {"type":"relationship","relationship_type":"mitigates","source_ref":"course-of-action--m1","target_ref":"attack-pattern--t1059"}
	]}`
	var b struct {
		Objects []stixObject `json:"objects"`
	}
	if err := json.Unmarshal([]byte(bundle), &b); err != nil {
		t.Fatal(err)
	}
	tactics, techs := parseMatrix(b.Objects)

	if len(tactics) != 2 {
		t.Fatalf("want 2 tactics, got %d", len(tactics))
	}
	// Order from the matrix: execution (index 0) before initial-access (index 1).
	byID := map[string]Tactic{}
	for _, t := range tactics {
		byID[t.ID] = t
	}
	if byID["TA0002"].Order != 0 || byID["TA0001"].Order != 1 {
		t.Errorf("tactic order wrong: %+v", tactics)
	}
	if byID["TA0001"].Shortname != "initial-access" || byID["TA0001"].Description != "Get in." {
		t.Errorf("TA0001 = %+v", byID["TA0001"])
	}

	tByID := map[string]MatrixTechnique{}
	for _, q := range techs {
		tByID[q.ID] = q
	}
	if len(techs) != 2 { // deprecated T9999 dropped
		t.Fatalf("want 2 techniques, got %d (%+v)", len(techs), techs)
	}
	if base := tByID["T1059"]; base.IsSub || len(base.Tactics) != 1 || base.Tactics[0] != "execution" {
		t.Errorf("T1059 = %+v", base)
	}
	if base := tByID["T1059"]; base.Detection == "" || len(base.Platforms) != 2 {
		t.Errorf("T1059 detection/platforms = %+v", base)
	}
	if base := tByID["T1059"]; len(base.Mitigations) != 1 || base.Mitigations[0].ID != "M1038" {
		t.Errorf("T1059 mitigations = %+v", base.Mitigations)
	}
	if sub := tByID["T1059.001"]; !sub.IsSub || sub.Parent != "T1059" {
		t.Errorf("T1059.001 = %+v", sub)
	}
}
