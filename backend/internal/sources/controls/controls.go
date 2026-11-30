// Package controls downloads the Center for Threat-Informed Defense mappings of
// MITRE ATT&CK techniques to NIST SP 800-53 Rev 5 security controls — the
// data-backed bridge from an adversary technique to the controls that mitigate
// it (and so, transitively, from a CVE's techniques to its controls).
package controls

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/fetch"
)

const feedURL = "https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/mappings/nist_800_53/attack-16.1/nist_800_53-rev5/enterprise/nist_800_53-rev5_attack-16.1-enterprise.json"

// Mapping is one technique↔control "mitigates" relation.
type Mapping struct {
	ControlID     string // AC-3
	ControlName   string // Access Enforcement
	Family        string // AC
	TechniqueID   string // T1666
	TechniqueName string
}

// Fetch returns every mappable ATT&CK→800-53 "mitigates" relation.
func Fetch(ctx context.Context, c *http.Client) ([]Mapping, error) {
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

func parse(body []byte) ([]Mapping, error) {
	var f struct {
		MappingObjects []struct {
			CapabilityID    string `json:"capability_id"`
			CapabilityGroup string `json:"capability_group"`
			CapabilityDesc  string `json:"capability_description"`
			MappingType     string `json:"mapping_type"`
			AttackObjectID  string `json:"attack_object_id"`
			AttackObjectNm  string `json:"attack_object_name"`
			Status          string `json:"status"`
		} `json:"mapping_objects"`
	}
	if err := json.Unmarshal(body, &f); err != nil {
		return nil, fmt.Errorf("parse controls json: %w", err)
	}
	out := make([]Mapping, 0, len(f.MappingObjects))
	seen := map[string]bool{}
	for _, m := range f.MappingObjects {
		ctrl := strings.TrimSpace(m.CapabilityID)
		tech := strings.TrimSpace(m.AttackObjectID)
		if ctrl == "" || tech == "" || m.Status == "non_mappable" {
			continue
		}
		key := ctrl + "|" + tech
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Mapping{
			ControlID:     ctrl,
			ControlName:   strings.TrimSpace(m.CapabilityDesc),
			Family:        strings.TrimSpace(m.CapabilityGroup),
			TechniqueID:   tech,
			TechniqueName: strings.TrimSpace(m.AttackObjectNm),
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no control mappings parsed")
	}
	return out, nil
}
