// Package ghsa fetches GitHub Security Advisories (the global advisory database)
// via the REST API, newest first, following cursor pagination for a bounded
// number of pages. Needs a GitHub token (GITHUB_TOKEN).
package ghsa

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const apiBase = "https://api.github.com/advisories?per_page=100&sort=published&direction=desc&type=reviewed"

// Advisory is a source-neutral GHSA record (the syncer maps it to db.Advisory).
type Advisory struct {
	GHSAID     string
	CVEID      string
	Summary    string
	Severity   string
	Published  *time.Time
	URL        string
	Ecosystems []string
	Packages   []string
	CWEIDs     []string
}

type rawAdvisory struct {
	GHSAID      string `json:"ghsa_id"`
	CVEID       string `json:"cve_id"`
	Summary     string `json:"summary"`
	Severity    string `json:"severity"`
	PublishedAt string `json:"published_at"`
	HTMLURL     string `json:"html_url"`
	CWEs        []struct {
		CWEID string `json:"cwe_id"`
	} `json:"cwes"`
	Vulnerabilities []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
	} `json:"vulnerabilities"`
}

var nextRe = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

// Fetch pulls up to maxPages pages (100 advisories each) of reviewed advisories.
func Fetch(ctx context.Context, client *http.Client, token string, maxPages int) ([]Advisory, error) {
	if token == "" {
		return nil, nil
	}
	url := apiBase
	var out []Advisory
	for page := 0; page < maxPages && url != ""; page++ {
		raws, next, err := fetchPage(ctx, client, url, token)
		if err != nil {
			if len(out) > 0 {
				break // partial result on a mid-run error
			}
			return nil, err
		}
		for _, r := range raws {
			out = append(out, convert(r))
		}
		url = next
	}
	return out, nil
}

func fetchPage(ctx context.Context, client *http.Client, url, token string) ([]rawAdvisory, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "pahredar")
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, resp.Body)
		return nil, "", &httpError{resp.StatusCode}
	}
	var raws []rawAdvisory
	if err := json.NewDecoder(resp.Body).Decode(&raws); err != nil {
		return nil, "", err
	}
	next := ""
	if m := nextRe.FindStringSubmatch(resp.Header.Get("Link")); m != nil {
		next = m[1]
	}
	return raws, next, nil
}

func convert(r rawAdvisory) Advisory {
	a := Advisory{
		GHSAID: r.GHSAID, CVEID: r.CVEID, Summary: r.Summary,
		Severity: strings.ToLower(r.Severity), URL: r.HTMLURL,
		Ecosystems: []string{}, Packages: []string{}, CWEIDs: []string{},
	}
	if t, err := time.Parse(time.RFC3339, r.PublishedAt); err == nil {
		a.Published = &t
	}
	for _, c := range r.CWEs {
		if c.CWEID != "" {
			a.CWEIDs = append(a.CWEIDs, c.CWEID)
		}
	}
	ecoSeen, pkgSeen := map[string]bool{}, map[string]bool{}
	for _, v := range r.Vulnerabilities {
		eco, name := v.Package.Ecosystem, v.Package.Name
		if eco != "" && !ecoSeen[eco] {
			ecoSeen[eco] = true
			a.Ecosystems = append(a.Ecosystems, eco)
		}
		if eco != "" && name != "" {
			key := eco + ":" + name
			if !pkgSeen[key] {
				pkgSeen[key] = true
				a.Packages = append(a.Packages, key)
			}
		}
	}
	return a
}

type httpError struct{ code int }

func (e *httpError) Error() string { return "github advisories: HTTP " + itoa(e.code) }

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
