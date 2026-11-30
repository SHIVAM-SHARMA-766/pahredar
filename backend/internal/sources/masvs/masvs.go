// Package masvs downloads the OWASP Mobile Application Security Verification
// Standard (MASVS) — the mobile counterpart to ASVS: control groups, each with
// verification controls.
package masvs

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/fetch"
	yaml "go.yaml.in/yaml/v3"
)

const feedURL = "https://github.com/OWASP/masvs/releases/download/v2.1.0/OWASP_MASVS.yaml"

// Control is one MASVS verification control.
type Control struct {
	ID          string // MASVS-STORAGE-1
	GroupID     string // MASVS-STORAGE
	GroupTitle  string // Storage
	Statement   string
	Description string
	Order       int
}

// Fetch returns the flattened MASVS controls in document order.
func Fetch(ctx context.Context, c *http.Client) ([]Control, error) {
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
		Groups []struct {
			ID       string `yaml:"id"`
			Title    string `yaml:"title"`
			Controls []struct {
				ID          string `yaml:"id"`
				Statement   string `yaml:"statement"`
				Description string `yaml:"description"`
			} `yaml:"controls"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parse MASVS yaml: %w", err)
	}
	var out []Control
	ord := 0
	for _, g := range doc.Groups {
		gid, gtitle := strings.TrimSpace(g.ID), strings.TrimSpace(g.Title)
		for _, ctl := range g.Controls {
			id := strings.TrimSpace(ctl.ID)
			if id == "" {
				continue
			}
			out = append(out, Control{
				ID: id, GroupID: gid, GroupTitle: gtitle,
				Statement:   strings.TrimSpace(ctl.Statement),
				Description: strings.TrimSpace(ctl.Description),
				Order:       ord,
			})
			ord++
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no MASVS controls parsed")
	}
	return out, nil
}
