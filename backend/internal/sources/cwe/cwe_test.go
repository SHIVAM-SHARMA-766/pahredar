package cwe

import "testing"

const sample = `<?xml version="1.0" encoding="UTF-8"?>
<Weakness_Catalog xmlns:xhtml="http://www.w3.org/1999/xhtml">
  <Weaknesses>
    <Weakness ID="918" Name="Server-Side Request Forgery" Abstraction="Base" Status="Incomplete" Diagram="/data/images/CWE-918-Diagram.png">
      <Description>The web server receives a URL and retrieves its contents without ensuring the destination is expected.</Description>
      <Extended_Description><xhtml:p>By providing URLs to unexpected hosts, attackers bypass firewalls.</xhtml:p></Extended_Description>
      <Likelihood_Of_Exploit>High</Likelihood_Of_Exploit>
      <Alternate_Terms>
        <Alternate_Term><Term>SSRF</Term><Role>Acronym</Role><Description>Server-Side Request Forgery</Description></Alternate_Term>
        <Alternate_Term><Term>XSPA</Term></Alternate_Term>
      </Alternate_Terms>
      <Common_Consequences>
        <Consequence><Scope>Confidentiality</Scope><Impact>Read Application Data</Impact></Consequence>
        <Consequence><Scope>Access Control</Scope><Impact>Bypass Protection Mechanism</Impact><Note>Used as a proxy for port scanning.</Note></Consequence>
      </Common_Consequences>
      <Detection_Methods>
        <Detection_Method><Method>Automated Static Analysis</Method><Description>SAST finds some instances.</Description></Detection_Method>
      </Detection_Methods>
      <Potential_Mitigations>
        <Mitigation><Phase>Implementation</Phase><Phase>Operation</Phase><Description>Use allowlists for outgoing requests.</Description></Mitigation>
      </Potential_Mitigations>
      <Demonstrative_Examples>
        <Demonstrative_Example>
          <Intro_Text>The following code fetches a user-supplied URL.</Intro_Text>
          <Example_Code Nature="Bad" Language="Python">url = request.args["u"]<xhtml:br/>r = requests.get(url)</Example_Code>
          <Body_Text>No validation is performed on the destination.</Body_Text>
        </Demonstrative_Example>
      </Demonstrative_Examples>
      <Observed_Examples>
        <Observed_Example><Reference>CVE-2021-1234</Reference><Description>SSRF in web proxy</Description><Link>https://x</Link></Observed_Example>
      </Observed_Examples>
      <Related_Weaknesses>
        <Related_Weakness Nature="ChildOf" CWE_ID="441" View_ID="1000" Ordinal="Primary"/>
        <Related_Weakness Nature="ChildOf" CWE_ID="610" View_ID="1003" Ordinal="Primary"/>
      </Related_Weaknesses>
    </Weakness>
    <Weakness ID="85" Name="DEPRECATED: Doubled Character XSS Manipulations" Abstraction="Variant" Status="Deprecated">
      <Description>This weakness has been deprecated.</Description>
    </Weakness>
  </Weaknesses>
</Weakness_Catalog>`

func TestParseXML(t *testing.T) {
	ws, err := parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if len(ws) != 2 {
		t.Fatalf("want 2 weaknesses, got %d", len(ws))
	}

	w := ws[0]
	if w.ID != "CWE-918" || w.Name == "" {
		t.Fatalf("id/name = %q %q", w.ID, w.Name)
	}
	if w.Status != "Incomplete" {
		t.Errorf("status = %q", w.Status)
	}
	if w.Diagram != "/data/images/CWE-918-Diagram.png" {
		t.Errorf("diagram = %q", w.Diagram)
	}
	if w.Likelihood != "High" {
		t.Errorf("likelihood = %q", w.Likelihood)
	}
	if w.Extended != "By providing URLs to unexpected hosts, attackers bypass firewalls." {
		t.Errorf("extended = %q", w.Extended)
	}
	if len(w.Alternates) != 2 || w.Alternates[0].Term != "SSRF" || w.Alternates[0].Description == "" {
		t.Errorf("alternates = %+v", w.Alternates)
	}
	if len(w.Consequence) != 2 || w.Consequence[1].Note == "" || w.Consequence[0].Scopes[0] != "Confidentiality" {
		t.Errorf("consequences = %+v", w.Consequence)
	}
	if len(w.Detection) != 1 || w.Detection[0].Method != "Automated Static Analysis" {
		t.Errorf("detection = %+v", w.Detection)
	}
	if len(w.Mitigation) != 1 || w.Mitigation[0].Phase != "Implementation, Operation" {
		t.Errorf("mitigation = %+v", w.Mitigation)
	}
	if len(w.Demos) != 1 || len(w.Demos[0].Blocks) != 3 {
		t.Fatalf("demo blocks = %+v", w.Demos)
	}
	b := w.Demos[0].Blocks
	if b[0].Kind != "text" || b[1].Kind != "code" || b[2].Kind != "text" {
		t.Errorf("block kinds = %q %q %q", b[0].Kind, b[1].Kind, b[2].Kind)
	}
	if b[1].Language != "Python" || b[1].Nature != "Bad" {
		t.Errorf("code meta = %+v", b[1])
	}
	if b[1].Text != "url = request.args[\"u\"]\nr = requests.get(url)" {
		t.Errorf("code text = %q", b[1].Text)
	}
	if len(w.Observed) != 1 || w.Observed[0].Reference != "CVE-2021-1234" {
		t.Errorf("observed = %+v", w.Observed)
	}
	// 441/view1000 kept; 610/view1003 dropped.
	if len(w.Related) != 1 || w.Related[0].CWE != "CWE-441" {
		t.Errorf("related = %+v", w.Related)
	}

	// The deprecated entry survives ingestion with its status.
	dep := ws[1]
	if dep.ID != "CWE-85" || dep.Status != "Deprecated" {
		t.Errorf("deprecated entry = %+v", dep)
	}
}

func TestDiagramURL(t *testing.T) {
	if got := DiagramURL("/data/images/CWE-918-Diagram.png"); got != "https://cwe.mitre.org/data/images/CWE-918-Diagram.png" {
		t.Errorf("DiagramURL = %q", got)
	}
	if DiagramURL("") != "" {
		t.Error("empty path should yield empty url")
	}
}
