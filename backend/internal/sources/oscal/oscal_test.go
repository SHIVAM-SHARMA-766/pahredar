package oscal

import (
	"strings"
	"testing"
)

const catalog = `{"catalog":{"groups":[{"id":"ac","class":"family","title":"Access Control","controls":[
 {"id":"ac-2","class":"SP800-53","title":"Account Management",
  "props":[{"name":"label","value":"AC-02","class":"zero-padded"},{"name":"label","value":"AC-2"}],
  "params":[{"id":"p1","label":"personnel or roles"},{"id":"p2","select":{"how-many":"one-or-more","choice":["daily","weekly"]}}],
  "links":[{"href":"#ac-3","rel":"related"}],
  "parts":[{"name":"statement","parts":[
    {"name":"item","props":[{"name":"label","value":"a."}],"prose":"Notify {{ insert: param, p1 }} {{ insert: param, p2 }};"},
    {"name":"item","props":[{"name":"label","value":"b."}],"prose":"Specify:","parts":[{"name":"item","props":[{"name":"label","value":"1."}],"prose":"users;"}]}]},
   {"name":"guidance","prose":"Guidance text."}],
  "controls":[{"id":"ac-2.1","title":"Automated","class":"SP800-53-enhancement","props":[{"name":"label","value":"AC-02(01)","class":"zero-padded"}]},
              {"id":"ac-2.2","title":"Gone","class":"SP800-53-enhancement","props":[{"name":"status","value":"withdrawn"}]}]},
 {"id":"ac-3","class":"SP800-53","title":"Access Enforcement","props":[{"name":"label","value":"AC-03","class":"zero-padded"}]}]}]}}`

func TestParseCatalog(t *testing.T) {
	cs, err := ParseCatalog([]byte(catalog), strings.ToUpper, DefaultLabel)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Control{}
	for _, c := range cs {
		got[c.ID] = c
	}
	if len(cs) != 4 { // family + ac-2 + ac-2.1 + ac-3; withdrawn ac-2.2 dropped
		t.Fatalf("got %d controls: %+v", len(cs), cs)
	}
	ac2 := got["AC-02"]
	want := "a. Notify [Assignment: organization-defined personnel or roles] [Selection (one or more): daily; weekly];\nb. Specify:\n  1. users;"
	if ac2.Statement != want {
		t.Errorf("statement:\n%q\nwant\n%q", ac2.Statement, want)
	}
	if ac2.Parent != "AC" || ac2.Guidance != "Guidance text." || len(ac2.Related) != 1 || ac2.Related[0] != "AC-03" {
		t.Errorf("unexpected AC-02: %+v", ac2)
	}
	if got["AC-02(01)"].Parent != "AC-02" {
		t.Errorf("enhancement parent = %q", got["AC-02(01)"].Parent)
	}
}
