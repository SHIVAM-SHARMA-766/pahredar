package attack

import (
	"encoding/json"
	"testing"
)

func TestParseKB(t *testing.T) {
	bundle := `{"objects":[
	  {"type":"x-mitre-matrix","id":"matrix--1","tactic_refs":["tactic--exec","tactic--ia"]},
	  {"type":"x-mitre-tactic","id":"tactic--ia","name":"Initial Access","x_mitre_shortname":"initial-access","description":"Get in.","external_references":[{"source_name":"mitre-attack","external_id":"TA0001"}]},
	  {"type":"x-mitre-tactic","id":"tactic--exec","name":"Execution","x_mitre_shortname":"execution","external_references":[{"source_name":"mitre-attack","external_id":"TA0002"}]},
	  {"type":"attack-pattern","id":"ap--t1059","name":"Command and Scripting Interpreter","description":"Run commands.","x_mitre_platforms":["Windows","Linux"],"kill_chain_phases":[{"kill_chain_name":"mitre-attack","phase_name":"execution"}],"external_references":[{"source_name":"mitre-attack","external_id":"T1059"}]},
	  {"type":"attack-pattern","id":"ap--t1059-001","name":"PowerShell","x_mitre_is_subtechnique":true,"kill_chain_phases":[{"kill_chain_name":"mitre-attack","phase_name":"execution"}],"external_references":[{"source_name":"mitre-attack","external_id":"T1059.001"}]},
	  {"type":"course-of-action","id":"coa--m1","name":"Execution Prevention","description":"Block risky execution.","external_references":[{"source_name":"mitre-attack","external_id":"M1038"}]},
	  {"type":"intrusion-set","id":"grp--g1","name":"APT-Test","description":"A test group.","aliases":["APT-Test","TestBear"],"external_references":[{"source_name":"mitre-attack","external_id":"G0001"}]},
	  {"type":"malware","id":"mal--s1","name":"TestRAT","description":"A RAT.","x_mitre_platforms":["Windows"],"external_references":[{"source_name":"mitre-attack","external_id":"S0001"}]},
	  {"type":"campaign","id":"campaign--c1","name":"Op Test","description":"A campaign.","external_references":[{"source_name":"mitre-attack","external_id":"C0001"}]},
	  {"type":"x-mitre-data-source","id":"ds--1","name":"Command","external_references":[{"source_name":"mitre-attack","external_id":"DS0017"}]},
	  {"type":"x-mitre-data-component","id":"dc--1","name":"Command Execution","x_mitre_data_source_ref":"ds--1"},
	  {"type":"relationship","relationship_type":"mitigates","source_ref":"coa--m1","target_ref":"ap--t1059"},
	  {"type":"relationship","relationship_type":"uses","source_ref":"grp--g1","target_ref":"ap--t1059"},
	  {"type":"relationship","relationship_type":"uses","source_ref":"grp--g1","target_ref":"mal--s1"},
	  {"type":"relationship","relationship_type":"uses","source_ref":"mal--s1","target_ref":"ap--t1059"},
	  {"type":"relationship","relationship_type":"uses","source_ref":"campaign--c1","target_ref":"ap--t1059"},
	  {"type":"relationship","relationship_type":"uses","source_ref":"campaign--c1","target_ref":"mal--s1"},
	  {"type":"relationship","relationship_type":"attributed-to","source_ref":"campaign--c1","target_ref":"grp--g1"},
	  {"type":"relationship","relationship_type":"detects","source_ref":"dc--1","target_ref":"ap--t1059"}
	]}`
	var b struct {
		Objects []stixObject `json:"objects"`
	}
	if err := json.Unmarshal([]byte(bundle), &b); err != nil {
		t.Fatal(err)
	}
	kb := parseKB(b.Objects)

	if len(kb.Tactics) != 2 || len(kb.Techniques) != 2 || len(kb.Groups) != 1 || len(kb.Software) != 1 || len(kb.Mitigations) != 1 || len(kb.Campaigns) != 1 || len(kb.DataSources) != 1 {
		t.Fatalf("counts: tactics=%d tech=%d groups=%d soft=%d mit=%d camp=%d ds=%d",
			len(kb.Tactics), len(kb.Techniques), len(kb.Groups), len(kb.Software), len(kb.Mitigations), len(kb.Campaigns), len(kb.DataSources))
	}

	tech := map[string]MatrixTechnique{}
	for _, tq := range kb.Techniques {
		tech[tq.ID] = tq
	}
	base := tech["T1059"]
	if len(base.Mitigations) != 1 || base.Mitigations[0].ID != "M1038" {
		t.Errorf("T1059 mitigations = %+v", base.Mitigations)
	}
	if len(base.Groups) != 1 || base.Groups[0] != "G0001" {
		t.Errorf("T1059 groups = %v", base.Groups)
	}
	if len(base.Software) != 1 || base.Software[0] != "S0001" {
		t.Errorf("T1059 software = %v", base.Software)
	}
	if len(base.DataSources) != 1 || base.DataSources[0] != "Command" {
		t.Errorf("T1059 datasources = %v", base.DataSources)
	}

	g := kb.Groups[0]
	if g.ID != "G0001" || len(g.Techniques) != 1 || len(g.Software) != 1 {
		t.Errorf("group = %+v", g)
	}
	s := kb.Software[0]
	if s.Type != "malware" || len(s.Techniques) != 1 || len(s.Groups) != 1 {
		t.Errorf("software = %+v", s)
	}
	m := kb.Mitigations[0]
	if m.ID != "M1038" || len(m.Techniques) != 1 {
		t.Errorf("mitigation = %+v", m)
	}
	c := kb.Campaigns[0]
	if len(c.Techniques) != 1 || len(c.Groups) != 1 || len(c.Software) != 1 {
		t.Errorf("campaign = %+v", c)
	}
}
