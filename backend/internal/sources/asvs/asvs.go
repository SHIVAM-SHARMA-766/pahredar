// Package asvs downloads the OWASP Application Security Verification Standard —
// a catalogue of security requirements organised by chapter and section, each
// tagged with the verification level (L1/L2/L3) at which it applies.
package asvs

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/fetch"
)

// feedURL is the OWASP ASVS 5.0 flat requirement export (one row per requirement).
const feedURL = "https://github.com/OWASP/ASVS/releases/download/latest/OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json"

// Requirement is one ASVS verification requirement.
type Requirement struct {
	ReqID       string // V1.1.1
	ChapterID   string // V1
	ChapterName string
	SectionID   string // V1.1
	SectionName string
	Description string
	Level       int // 1, 2 or 3; 0 when unspecified
}

type flatFile struct {
	Requirements []struct {
		ChapterID   string `json:"chapter_id"`
		ChapterName string `json:"chapter_name"`
		SectionID   string `json:"section_id"`
		SectionName string `json:"section_name"`
		ReqID       string `json:"req_id"`
		ReqDesc     string `json:"req_description"`
		L           string `json:"L"`
	} `json:"requirements"`
}

// Fetch returns every ASVS requirement.
func Fetch(ctx context.Context, c *http.Client) ([]Requirement, error) {
	resp, err := fetch.Get(ctx, c, feedURL, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	return parse(body)
}

func parse(body []byte) ([]Requirement, error) {
	var f flatFile
	if err := json.Unmarshal(body, &f); err != nil {
		return nil, fmt.Errorf("parse ASVS json: %w", err)
	}
	out := make([]Requirement, 0, len(f.Requirements))
	for _, r := range f.Requirements {
		id := strings.TrimSpace(r.ReqID)
		if id == "" {
			continue
		}
		level := 0
		switch strings.TrimSpace(r.L) {
		case "1":
			level = 1
		case "2":
			level = 2
		case "3":
			level = 3
		}
		out = append(out, Requirement{
			ReqID:       id,
			ChapterID:   strings.TrimSpace(r.ChapterID),
			ChapterName: strings.TrimSpace(r.ChapterName),
			SectionID:   strings.TrimSpace(r.SectionID),
			SectionName: strings.TrimSpace(r.SectionName),
			Description: strings.TrimSpace(r.ReqDesc),
			Level:       level,
		})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no ASVS requirements parsed")
	}
	return out, nil
}
