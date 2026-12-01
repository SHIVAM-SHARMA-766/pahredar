// Package csf downloads the NIST Cybersecurity Framework (CSF) 2.0 Core from
// NIST's official OSCAL catalog and flattens its functions → categories →
// subcategories into a browsable catalogue. Withdrawn CSF 1.1 entries, which
// the catalog keeps for traceability, are dropped.
package csf

import (
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/fetch"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/oscal"
)

const feedURL = "https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/CSF/v2.0/json/NIST_CSF_v2.0_catalog.json"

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

// Fetch returns the CSF 2.0 Core elements in document order.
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
	cs, err := oscal.ParseCatalog(body, func(g string) string { return g }, oscal.IDLabel)
	if err != nil {
		return nil, err
	}
	funcOf := map[string]string{}
	out := make([]Element, 0, len(cs))
	for _, x := range cs {
		e := Element{ID: x.ID, Parent: x.Parent, Title: x.Title, Text: x.Statement, Order: x.Order}
		switch x.Kind {
		case "family":
			e.Kind, e.Func = "function", x.ID
		case "category", "subcategory":
			e.Kind, e.Func = x.Kind, funcOf[x.Parent]
		default:
			continue
		}
		funcOf[x.ID] = e.Func
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no CSF elements parsed")
	}
	return out, nil
}
