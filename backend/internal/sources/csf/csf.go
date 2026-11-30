// Package csf downloads the NIST Cybersecurity Framework (CSF) 2.0 Core from
// NIST's reference service and flattens its functions → categories →
// subcategories into a browsable catalogue.
package csf

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/fetch"
)

const feedURL = "https://csrc.nist.gov/extensions/nudp/services/json/csf/elements"

// Element is one node of the CSF Core: a function, category or subcategory.
type Element struct {
	ID     string // GV, GV.OC, GV.OC-01
	Kind   string // function | category | subcategory
	Parent string
	Func   string // owning function id (GV)
	Title  string
	Text   string
	Order  int
}

type apiElement struct {
	ElementIdentifier     string       `json:"elementIdentifier"`
	ElementTypeIdentifier string       `json:"elementTypeIdentifier"`
	Title                 string       `json:"title"`
	Text                  string       `json:"text"`
	Elements              []apiElement `json:"elements"`
}

// Fetch returns the flattened CSF 2.0 Core elements in document order.
func Fetch(ctx context.Context, c *http.Client) ([]Element, error) {
	resp, err := fetch.Get(ctx, c, feedURL, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Response struct {
			Elements []apiElement `json:"elements"`
		} `json:"response"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parse CSF json: %w", err)
	}
	var out []Element
	ord := 0
	for _, fn := range doc.Response.Elements {
		if fn.ElementTypeIdentifier != "function" {
			continue
		}
		fid := strings.TrimSpace(fn.ElementIdentifier)
		out = append(out, Element{ID: fid, Kind: "function", Func: fid, Title: clean(fn.Title), Text: clean(fn.Text), Order: ord})
		ord++
		for _, cat := range fn.Elements {
			if cat.ElementTypeIdentifier != "category" {
				continue
			}
			cid := strings.TrimSpace(cat.ElementIdentifier)
			out = append(out, Element{ID: cid, Kind: "category", Parent: fid, Func: fid, Title: clean(cat.Title), Text: clean(cat.Text), Order: ord})
			ord++
			for _, sub := range cat.Elements {
				if sub.ElementTypeIdentifier != "subcategory" {
					continue
				}
				sid := strings.TrimSpace(sub.ElementIdentifier)
				out = append(out, Element{ID: sid, Kind: "subcategory", Parent: cid, Func: fid, Title: clean(sub.Title), Text: clean(sub.Text), Order: ord})
				ord++
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no CSF elements parsed")
	}
	return out, nil
}

func clean(s string) string { return strings.TrimSpace(s) }
