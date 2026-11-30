// Package wstg downloads the OWASP Web Security Testing Guide checklist — test
// categories, each with the individual tests (id, name, objectives, reference).
package wstg

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/fetch"
)

const feedURL = "https://raw.githubusercontent.com/OWASP/wstg/master/checklists/checklist.json"

// Test is one WSTG test.
type Test struct {
	ID         string // WSTG-INFO-01
	Category   string // Information Gathering
	CategoryID string // WSTG-INFO
	Name       string
	Reference  string
	Objectives []string
	Order      int
}

// Fetch returns the flattened WSTG tests in document order.
func Fetch(ctx context.Context, c *http.Client) ([]Test, error) {
	resp, err := fetch.Get(ctx, c, feedURL, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Categories map[string]struct {
			ID    string `json:"id"`
			Tests []struct {
				Name       string   `json:"name"`
				ID         string   `json:"id"`
				Reference  string   `json:"reference"`
				Objectives []string `json:"objectives"`
			} `json:"tests"`
		} `json:"categories"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parse WSTG json: %w", err)
	}
	var out []Test
	for name, cat := range doc.Categories {
		for _, t := range cat.Tests {
			id := strings.TrimSpace(t.ID)
			if id == "" {
				continue
			}
			out = append(out, Test{
				ID: id, Category: strings.TrimSpace(name), CategoryID: strings.TrimSpace(cat.ID),
				Name: strings.TrimSpace(t.Name), Reference: strings.TrimSpace(t.Reference),
				Objectives: t.Objectives,
			})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no WSTG tests parsed")
	}
	// Map iteration is unordered; sort by test id for a stable catalogue.
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	for i := range out {
		out[i].Order = i
	}
	return out, nil
}
