package easm

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/platform"
)

// Summary is a derived attack-surface report for an asset (spec R02–R08
// condensed): registration, counts, subdomains, IPs, certs, email posture. It
// is a view over asset_record, not stored.
type Summary struct {
	AssetID      int64           `json:"asset_id"`
	Registration json.RawMessage `json:"registration,omitempty"`
	Counts       map[string]int  `json:"counts"`
	Subdomains   []string        `json:"subdomains"`
	IPs          []ipSummary     `json:"ips"`
	Certs        certSummary     `json:"certs"`
	Email        emailSummary    `json:"email"`
	// Enriched attack-surface signals (from the expanded collectors).
	CDNWAF       []edgeSummary   `json:"cdn_waf"`
	ExposedPaths []exposedPath   `json:"exposed_paths"`
	APIs         []string        `json:"apis"`
	Related      []string        `json:"related_domains"`
	Repos        []string        `json:"repos"`
	SMTP         []smtpSummary   `json:"smtp"`
	WellKnown    map[string]bool `json:"well_known"`
	ArchivedURLs int             `json:"archived_urls"`
	Scripts      int             `json:"scripts"`
	LastRun      *db.ScanRun     `json:"last_run,omitempty"`
}

type ipSummary struct {
	IP      string `json:"ip"`
	Org     string `json:"org,omitempty"`
	Network string `json:"network,omitempty"`
	Country string `json:"country,omitempty"`
}
type certSummary struct {
	Count           int    `json:"count"`
	SoonestNotAfter string `json:"soonest_not_after,omitempty"`
}
type emailSummary struct {
	SPF    *bool  `json:"spf,omitempty"`
	DMARC  *bool  `json:"dmarc,omitempty"`
	Policy string `json:"dmarc_policy,omitempty"`
	DKIM   bool   `json:"dkim"`
	MTASTS bool   `json:"mta_sts"`
	TLSRPT bool   `json:"tls_rpt"`
	BIMI   bool   `json:"bimi"`
}
type edgeSummary struct {
	Provider string `json:"provider"`
	Kind     string `json:"kind"`
}
type exposedPath struct {
	Path     string `json:"path"`
	Status   int    `json:"status"`
	Severity string `json:"severity"`
	Label    string `json:"label"`
}
type smtpSummary struct {
	MX       string `json:"mx"`
	STARTTLS bool   `json:"starttls"`
}

// summary builds the report for an asset from its records.
func (s *Service) summary(w http.ResponseWriter, r *http.Request) {
	a, ok := s.accessibleAssetByPath(w, r)
	if !ok {
		return
	}
	records, err := s.Store.ListRecords(r.Context(), a.ID, "")
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	out := buildSummary(a.ID, records)
	if runs, err := s.Store.ListScanRuns(r.Context(), a.ID, 1); err == nil && len(runs) > 0 {
		out.LastRun = &runs[0]
	}
	platform.WriteJSON(w, http.StatusOK, out)
}

func buildSummary(assetID int64, records []db.AssetRecord) Summary {
	sum := Summary{
		AssetID: assetID, Counts: map[string]int{}, Subdomains: []string{}, IPs: []ipSummary{},
		CDNWAF: []edgeSummary{}, ExposedPaths: []exposedPath{}, APIs: []string{},
		Related: []string{}, Repos: []string{}, SMTP: []smtpSummary{}, WellKnown: map[string]bool{},
	}
	ipByKey := map[string]*ipSummary{}

	for _, rec := range records {
		sum.Counts[rec.Category]++
		switch rec.Category {
		case "whois":
			if rec.Key == "registration" {
				sum.Registration = rec.Data
			}
		case "subdomain":
			sum.Subdomains = append(sum.Subdomains, rec.Key)
		case "ip":
			ip := ipByKey[rec.Key]
			if ip == nil {
				ip = &ipSummary{IP: rec.Key}
				ipByKey[rec.Key] = ip
			}
			var d struct {
				Org, Network, Country string
			}
			if json.Unmarshal(rec.Data, &d) == nil {
				if d.Org != "" {
					ip.Org = d.Org
				}
				if d.Network != "" {
					ip.Network = d.Network
				}
				if d.Country != "" {
					ip.Country = d.Country
				}
			}
		case "cert":
			sum.Certs.Count++
			var d struct {
				NotAfter string `json:"not_after"`
			}
			if json.Unmarshal(rec.Data, &d) == nil && d.NotAfter != "" {
				if sum.Certs.SoonestNotAfter == "" || d.NotAfter < sum.Certs.SoonestNotAfter {
					sum.Certs.SoonestNotAfter = d.NotAfter
				}
			}
		case "email":
			var d struct {
				Present bool   `json:"present"`
				Policy  string `json:"policy"`
			}
			_ = json.Unmarshal(rec.Data, &d)
			p := d.Present
			switch {
			case rec.Key == "spf":
				sum.Email.SPF = &p
			case rec.Key == "dmarc":
				sum.Email.DMARC = &p
				sum.Email.Policy = d.Policy
			case rec.Key == "mta_sts":
				sum.Email.MTASTS = p
			case rec.Key == "tls_rpt":
				sum.Email.TLSRPT = p
			case rec.Key == "bimi":
				sum.Email.BIMI = p
			case strings.HasPrefix(rec.Key, "dkim:"):
				sum.Email.DKIM = true
			}
		case "cdn_waf":
			var d struct{ Provider, Kind string }
			if json.Unmarshal(rec.Data, &d) == nil && d.Provider != "" {
				sum.CDNWAF = append(sum.CDNWAF, edgeSummary{Provider: d.Provider, Kind: d.Kind})
			}
		case "exposed_path":
			var d struct {
				Path, Label, Severity string
				Status                int
			}
			if json.Unmarshal(rec.Data, &d) == nil {
				sum.ExposedPaths = append(sum.ExposedPaths, exposedPath{Path: d.Path, Status: d.Status, Severity: d.Severity, Label: d.Label})
			}
		case "api":
			if rec.Key != "cors" {
				sum.APIs = append(sum.APIs, rec.Key)
			}
		case "related_domain":
			sum.Related = append(sum.Related, rec.Key)
		case "repo_ref":
			sum.Repos = append(sum.Repos, rec.Key)
		case "smtp":
			var d struct {
				MX       string
				STARTTLS bool
			}
			if json.Unmarshal(rec.Data, &d) == nil {
				sum.SMTP = append(sum.SMTP, smtpSummary{MX: d.MX, STARTTLS: d.STARTTLS})
			}
		case "url":
			sum.ArchivedURLs++
		case "script":
			sum.Scripts++
		case "well_known":
			var d struct{ Present bool }
			if json.Unmarshal(rec.Data, &d) == nil && d.Present {
				sum.WellKnown[rec.Key] = true
			}
		}
	}
	sort.Strings(sum.Subdomains)
	sort.Strings(sum.Related)
	sort.Strings(sum.Repos)
	sort.Strings(sum.APIs)
	sort.Slice(sum.ExposedPaths, func(i, j int) bool { return sum.ExposedPaths[i].Path < sum.ExposedPaths[j].Path })
	for _, ip := range ipByKey {
		sum.IPs = append(sum.IPs, *ip)
	}
	sort.Slice(sum.IPs, func(i, j int) bool { return sum.IPs[i].IP < sum.IPs[j].IP })
	return sum
}

// promote turns a discovered hostname into a tracked asset under the parent's
// client (an explicit operator decision — discovered assets are not auto-created).
func (s *Service) promote(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ParentAssetID int64  `json:"parent_asset_id"`
		Value         string `json:"value"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil || body.ParentAssetID == 0 || body.Value == "" {
		platform.WriteError(w, http.StatusBadRequest, `body must be {"parent_asset_id": <id>, "value": "sub.example.com"}`)
		return
	}
	parent, ok := s.accessibleAsset(w, r, body.ParentAssetID)
	if !ok {
		return
	}
	if parent.ClientID == nil {
		platform.WriteError(w, http.StatusBadRequest, "parent asset has no client to inherit")
		return
	}
	id, err := s.Store.CreateAsset(r.Context(), *parent.ClientID, "domain", body.Value, "discovered via EASM", nil)
	if err != nil {
		platform.InternalError(w, r, err)
		return
	}
	s.Log.Info("easm promoted asset", "value", body.Value, "client_id", *parent.ClientID)
	platform.WriteJSON(w, http.StatusCreated, map[string]any{"id": id})
}
