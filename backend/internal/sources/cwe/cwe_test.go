package cwe

import "testing"

func TestParseConsequences(t *testing.T) {
	field := `::SCOPE:Access Control:SCOPE:Confidentiality:IMPACT:Bypass Protection Mechanism:IMPACT:Read Application Data:NOTE:The most common attack.::SCOPE:Integrity:IMPACT:Modify Application Data::`
	cs := parseConsequences(field)
	if len(cs) != 2 {
		t.Fatalf("want 2 consequences, got %d (%+v)", len(cs), cs)
	}
	if len(cs[0].Scopes) != 2 || cs[0].Scopes[0] != "Access Control" {
		t.Errorf("scopes = %v", cs[0].Scopes)
	}
	if len(cs[0].Impacts) != 2 || cs[0].Impacts[1] != "Read Application Data" {
		t.Errorf("impacts = %v", cs[0].Impacts)
	}
	if cs[0].Note == "" {
		t.Errorf("note missing: %+v", cs[0])
	}
}

func TestParseMitigations(t *testing.T) {
	field := `::PHASE:Architecture and Design:STRATEGY:Libraries or Frameworks:DESCRIPTION:Use a vetted library.::PHASE:Implementation:DESCRIPTION:Encode output properly.::`
	ms := parseMitigations(field)
	if len(ms) != 2 || ms[0].Phase != "Architecture and Design" || ms[0].Description != "Use a vetted library." {
		t.Errorf("mitigations = %+v", ms)
	}
	if ms[1].Description != "Encode output properly." {
		t.Errorf("m1 = %+v", ms[1])
	}
}

func TestParseObserved(t *testing.T) {
	field := `::REFERENCE:CVE-2024-49038:DESCRIPTION:XSS in AI assistant:LINK:https://www.cve.org/x::REFERENCE:CVE-2024-54142:DESCRIPTION:HTML entities lead to XSS:LINK:https://y::`
	os := parseObserved(field)
	if len(os) != 2 || os[0].Reference != "CVE-2024-49038" || os[0].Description != "XSS in AI assistant" {
		t.Errorf("observed = %+v", os)
	}
	if os[1].Reference != "CVE-2024-54142" {
		t.Errorf("o1 = %+v", os[1])
	}
}

func TestParseRelated(t *testing.T) {
	field := `::NATURE:ChildOf:CWE ID:74:VIEW ID:1000:ORDINAL:Primary::NATURE:ChildOf:CWE ID:74:VIEW ID:1003:ORDINAL:Primary::NATURE:PeerOf:CWE ID:352:VIEW ID:1000::`
	rs := parseRelated(field)
	// 74/view1000 kept; 74/view1003 dropped (not view 1000); 352 kept.
	if len(rs) != 2 {
		t.Fatalf("want 2 related, got %d (%+v)", len(rs), rs)
	}
	if rs[0].Nature != "ChildOf" || rs[0].CWE != "CWE-74" {
		t.Errorf("r0 = %+v", rs[0])
	}
	if rs[1].CWE != "CWE-352" {
		t.Errorf("r1 = %+v", rs[1])
	}
}
