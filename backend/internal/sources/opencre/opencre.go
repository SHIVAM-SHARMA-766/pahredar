// Package opencre crawls OpenCRE (the OWASP Common Requirement Enumeration) —
// a graph of security topics, each linking to the places it is covered across
// standards (OWASP Top 10, ASVS, NIST, CWE, CAPEC, …). The data lives behind a
// per-node API, so this does a bounded breadth-first crawl of the CRE graph and
// keeps the topics that carry at least one standard link.
package opencre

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

const (
	rootURL = "https://www.opencre.org/rest/v1/root_cres"
	nodeURL = "https://www.opencre.org/rest/v1/id/"
	// maxNodes bounds the crawl so a graph change cannot make it unbounded.
	maxNodes = 2000
	// workers bounds concurrent requests to be a polite client.
	workers = 6
)

// Standard is one place a topic is covered (a section of a standard).
type Standard struct {
	Name      string `json:"name"`
	Section   string `json:"section,omitempty"`
	Hyperlink string `json:"hyperlink,omitempty"`
}

// Topic is one CRE node that carries standard links.
type Topic struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Group     string     `json:"group"` // top-level ancestor, for grouping
	Standards []Standard `json:"standards"`
}

type apiDoc struct {
	Doctype   string `json:"doctype"`
	ID        string `json:"id"`
	Name      string `json:"name"`
	Section   string `json:"section"`
	Hyperlink string `json:"hyperlink"`
	Links     []struct {
		Ltype    string `json:"ltype"`
		Document apiDoc `json:"document"`
	} `json:"links"`
}

// Fetch crawls the CRE graph and returns the topics that carry standards.
func Fetch(ctx context.Context, c *http.Client) ([]Topic, error) {
	roots, err := fetchRoots(ctx, c)
	if err != nil {
		return nil, err
	}
	if len(roots) == 0 {
		return nil, fmt.Errorf("OpenCRE returned no root topics")
	}

	var (
		mu      sync.Mutex
		visited = map[string]bool{}
		out     []Topic
		sem     = make(chan struct{}, workers)
		wg      sync.WaitGroup
	)
	var crawl func(id, group string)
	crawl = func(id, group string) {
		defer wg.Done()
		mu.Lock()
		if visited[id] || len(visited) >= maxNodes {
			mu.Unlock()
			return
		}
		visited[id] = true
		mu.Unlock()

		sem <- struct{}{}
		node, err := fetchNode(ctx, c, id)
		<-sem
		if err != nil || node == nil {
			return // tolerate a missing/failed node
		}

		var topic Topic
		topic.ID, topic.Name, topic.Group = node.ID, node.Name, group
		var children []string
		seen := map[string]bool{}
		for _, l := range node.Links {
			d := l.Document
			switch {
			case d.Doctype == "Standard" && l.Ltype == "Linked To":
				name := strings.TrimSpace(d.Name)
				if name == "" {
					continue
				}
				key := name + "|" + d.Section + "|" + d.Hyperlink
				if seen[key] {
					continue
				}
				seen[key] = true
				topic.Standards = append(topic.Standards, Standard{Name: name, Section: strings.TrimSpace(d.Section), Hyperlink: strings.TrimSpace(d.Hyperlink)})
			case d.Doctype == "CRE" && l.Ltype == "Contains" && d.ID != "":
				children = append(children, d.ID)
			}
		}
		if len(topic.Standards) > 0 {
			mu.Lock()
			out = append(out, topic)
			mu.Unlock()
		}
		for _, ch := range children {
			wg.Add(1)
			go crawl(ch, group)
		}
	}

	for _, r := range roots {
		wg.Add(1)
		go crawl(r.ID, r.Name)
	}
	wg.Wait()
	if len(out) == 0 {
		return nil, fmt.Errorf("OpenCRE crawl found no standard links")
	}
	return out, nil
}

func fetchRoots(ctx context.Context, c *http.Client) ([]apiDoc, error) {
	var env struct {
		Data []apiDoc `json:"data"`
	}
	if err := getJSON(ctx, c, rootURL, &env); err != nil {
		return nil, err
	}
	return env.Data, nil
}

func fetchNode(ctx context.Context, c *http.Client, id string) (*apiDoc, error) {
	var env struct {
		Data apiDoc `json:"data"`
	}
	if err := getJSON(ctx, c, nodeURL+id, &env); err != nil {
		return nil, err
	}
	return &env.Data, nil
}

func getJSON(ctx context.Context, c *http.Client, url string, v any) error {
	resp, err := fetch.Get(ctx, c, url, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, v)
}
