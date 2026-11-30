// Package d3fendmap resolves the MITRE D3FEND defensive techniques that counter
// each MITRE ATT&CK technique. D3FEND derives these through its artifact model,
// so the mapping is only available per-technique from the D3FEND API; this does
// a bounded, failure-tolerant crawl over the Enterprise techniques it is given.
package d3fendmap

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/fetch"
)

const apiBase = "https://d3fend.mitre.org/api/offensive-technique/attack/"

const workers = 6

// Mapping is one ATT&CK technique → D3FEND defensive technique "countered by".
type Mapping struct {
	TechniqueID string // T1059
	D3fendID    string // D3-FA
	D3fendName  string // File Analysis
}

// Fetch crawls the D3FEND API for every given ATT&CK technique id and returns
// the defensive techniques that counter each. Missing/failed techniques are
// skipped.
func Fetch(ctx context.Context, c *http.Client, techIDs []string) ([]Mapping, error) {
	var (
		mu  sync.Mutex
		out []Mapping
		wg  sync.WaitGroup
		sem = make(chan struct{}, workers)
	)
	for _, id := range techIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		wg.Add(1)
		go func(tid string) {
			defer wg.Done()
			sem <- struct{}{}
			defs, err := fetchOne(ctx, c, tid)
			<-sem
			if err != nil {
				return // tolerate
			}
			if len(defs) == 0 {
				return
			}
			mu.Lock()
			out = append(out, defs...)
			mu.Unlock()
		}(id)
	}
	wg.Wait()
	if len(out) == 0 {
		return nil, fmt.Errorf("D3FEND returned no mappings")
	}
	return out, nil
}

func fetchOne(ctx context.Context, c *http.Client, techID string) ([]Mapping, error) {
	resp, err := fetch.Get(ctx, c, apiBase+techID+".json", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", techID, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	var doc struct {
		OffToDef struct {
			Results struct {
				Bindings []map[string]struct {
					Value string `json:"value"`
				} `json:"bindings"`
			} `json:"results"`
		} `json:"off_to_def"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []Mapping
	for _, b := range doc.OffToDef.Results.Bindings {
		did := strings.TrimSpace(b["def_tech_id"].Value)
		if did == "" || seen[did] {
			continue
		}
		seen[did] = true
		out = append(out, Mapping{TechniqueID: techID, D3fendID: did, D3fendName: strings.TrimSpace(b["def_tech_label"].Value)})
	}
	return out, nil
}
