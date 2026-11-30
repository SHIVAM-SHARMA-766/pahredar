package controls

import "testing"

const sample = `{"metadata":{},"mapping_objects":[
 {"capability_id":"CM-03","capability_group":"CM","capability_description":"Configuration Change Control","mapping_type":"mitigates","attack_object_id":"T1666","attack_object_name":"Modify Cloud Resource Hierarchy","status":"complete"},
 {"capability_id":"AC-03","capability_group":"AC","capability_description":"Access Enforcement","mapping_type":"mitigates","attack_object_id":"T1666","attack_object_name":"Modify Cloud Resource Hierarchy","status":"complete"},
 {"capability_id":null,"capability_group":null,"attack_object_id":"T1496.002","attack_object_name":"Bandwidth Hijacking","status":"non_mappable"},
 {"capability_id":"CM-03","capability_group":"CM","capability_description":"Configuration Change Control","mapping_type":"mitigates","attack_object_id":"T1666","attack_object_name":"Modify Cloud Resource Hierarchy","status":"complete"}
]}`

func TestParse(t *testing.T) {
	ms, err := parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	// 2 unique mappable (the non_mappable dropped, the duplicate deduped).
	if len(ms) != 2 {
		t.Fatalf("want 2, got %d (%+v)", len(ms), ms)
	}
	if ms[0].ControlID != "CM-03" || ms[0].Family != "CM" || ms[0].ControlName != "Configuration Change Control" || ms[0].TechniqueID != "T1666" {
		t.Errorf("m0 = %+v", ms[0])
	}
	if ms[1].ControlID != "AC-03" {
		t.Errorf("m1 = %+v", ms[1])
	}
}
