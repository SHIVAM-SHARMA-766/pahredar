// Package car downloads the MITRE Cyber Analytics Repository (CAR) — detection
// analytics, each mapped to the ATT&CK techniques it helps detect.
package car

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/fetch"
)

const feedURL = "https://car.mitre.org/data/analytics.json"

// Analytic is one CAR detection analytic.
type Analytic struct {
	ID         string    // CAR-2020-09-004
	Title      string    // Credentials in Files & Registry
	Fields     []string  // data-model fields it reads
	Techniques []CARTech // mapped ATT&CK techniques
}

// CARTech is an ATT&CK technique a CAR analytic helps detect.
type CARTech struct {
	ID       string   `json:"id"`       // T1552
	Coverage string   `json:"coverage"` // Low | Moderate | High
	Tactics  []string `json:"tactics,omitempty"`
}

// Fetch returns every CAR analytic with its ATT&CK coverage.
func Fetch(ctx context.Context, c *http.Client) ([]Analytic, error) {
	resp, err := fetch.Get(ctx, c, feedURL, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	// The file is a single-key object wrapping the analytics array.
	var wrapper map[string][]struct {
		ShortName string   `json:"shortName"`
		Name      string   `json:"name"`
		Fields    []string `json:"fields"`
		Attack    []struct {
			Tactics   []string `json:"tactics"`
			Technique string   `json:"technique"` // "Technique/T1552"
			Coverage  string   `json:"coverage"`
		} `json:"attack"`
	}
	if err := json.Unmarshal(body, &wrapper); err != nil {
		return nil, fmt.Errorf("parse CAR json: %w", err)
	}
	var raws []struct {
		ShortName string   `json:"shortName"`
		Name      string   `json:"name"`
		Fields    []string `json:"fields"`
		Attack    []struct {
			Tactics   []string `json:"tactics"`
			Technique string   `json:"technique"`
			Coverage  string   `json:"coverage"`
		} `json:"attack"`
	}
	for _, v := range wrapper {
		raws = v
		break
	}
	var out []Analytic
	for _, r := range raws {
		id := strings.TrimSpace(r.Name)
		if id == "" {
			continue
		}
		a := Analytic{ID: id, Title: strings.TrimSpace(r.ShortName), Fields: r.Fields}
		seen := map[string]bool{}
		for _, t := range r.Attack {
			tid := strings.TrimPrefix(strings.TrimSpace(t.Technique), "Technique/")
			if tid == "" || seen[tid] {
				continue
			}
			seen[tid] = true
			a.Techniques = append(a.Techniques, CARTech{ID: tid, Coverage: strings.TrimSpace(t.Coverage), Tactics: t.Tactics})
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no CAR analytics parsed")
	}
	return out, nil
}
