package db

import (
	"encoding/json"
	"testing"
)

func TestDiffDoc(t *testing.T) {
	one := int64(1)
	old := AssetDoc{AccountID: &one, Label: "vm", Status: "active", Tags: []string{"a"}, Attrs: json.RawMessage(`{"b":2, "a":1}`)}
	same := AssetDoc{AccountID: &one, Label: "vm", Status: "active", Tags: []string{"a"}, Attrs: json.RawMessage(`{"a":1,"b":2}`)}
	if d := diffDoc(old, same); len(d) != 0 {
		t.Fatalf("key order or whitespace in attrs must not count as a change: %v", d)
	}
	nw := same
	nw.Owner, nw.AccountID, nw.Attrs = "ops", nil, json.RawMessage(`{"a":1}`)
	d := diffDoc(old, nw)
	got := map[string]bool{}
	for _, c := range d {
		got[c[0]] = true
	}
	if len(d) != 3 || !got["owner"] || !got["account"] || !got["attributes"] {
		t.Fatalf("want owner, account and attributes changed, got %v", d)
	}
}
