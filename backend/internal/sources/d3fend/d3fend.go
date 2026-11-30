// Package d3fend downloads MITRE D3FEND — the defensive-technique knowledge base
// that is the counterpart to ATT&CK's offensive techniques. The public CSV holds
// the full taxonomy: seven defensive tactics, each a tree of techniques and
// sub-techniques with definitions.
package d3fend

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/fetch"
)

const feedURL = "https://d3fend.mitre.org/ontologies/d3fend.csv"

// Tactics is the fixed order D3FEND presents its tactics in (the defensive
// kill-chain), used to lay out the matrix.
var Tactics = []string{"Model", "Harden", "Detect", "Isolate", "Deceive", "Evict", "Restore"}

// Technique is one node of the D3FEND taxonomy.
type Technique struct {
	ID         string // D3-XXX
	Name       string
	Tactic     string
	Parent     string // D3-id of the parent, "" for a top-level branch
	IsBranch   bool   // a grouping category (no definition), e.g. "Network Mapping"
	Definition string
}

// Fetch returns every D3FEND technique, with parent links inferred from the
// CSV's depth columns.
func Fetch(ctx context.Context, c *http.Client) ([]Technique, error) {
	resp, err := fetch.Get(ctx, c, feedURL, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	return parse(body)
}

func parse(body []byte) ([]Technique, error) {
	cr := csv.NewReader(strings.NewReader(string(body)))
	cr.FieldsPerRecord = -1
	header, err := cr.Read()
	if err != nil {
		return nil, err
	}
	// Columns: ID, D3FEND Tactic, Technique (depth 0), Level 0 (depth 1),
	// Level 1 (depth 2), Definition.
	if len(header) < 6 || strings.TrimSpace(header[0]) != "ID" {
		return nil, fmt.Errorf("unexpected D3FEND header %q", header)
	}
	var out []Technique
	// Track the most recent id at depth 0 and depth 1 within the current tactic
	// so a deeper row can point at its parent.
	var lastAt [2]string
	var curTactic string
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(rec) < 6 {
			continue
		}
		id := strings.TrimSpace(rec[0])
		tactic := strings.TrimSpace(rec[1])
		if id == "" || tactic == "" {
			continue
		}
		if tactic != curTactic {
			curTactic = tactic
			lastAt = [2]string{}
		}
		// Depth is which of the three name columns is populated.
		depth, name := 0, ""
		switch {
		case strings.TrimSpace(rec[2]) != "":
			depth, name = 0, strings.TrimSpace(rec[2])
		case strings.TrimSpace(rec[3]) != "":
			depth, name = 1, strings.TrimSpace(rec[3])
		case strings.TrimSpace(rec[4]) != "":
			depth, name = 2, strings.TrimSpace(rec[4])
		default:
			continue
		}
		def := strings.TrimSpace(rec[5])
		t := Technique{ID: id, Name: name, Tactic: tactic, Definition: def, IsBranch: def == "" && depth == 0}
		if depth > 0 {
			t.Parent = lastAt[depth-1]
		}
		if depth < 2 {
			lastAt[depth] = id
		}
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no D3FEND techniques parsed")
	}
	return out, nil
}
