package syncer

import (
	"context"
	"encoding/json"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/attack"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/controls"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/d3fendmap"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/debian"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/euvd"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/ghsa"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/ioc"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/vulncheck"
)

const (
	SourceEUVD         = "euvd"
	SourceAttack       = "attack"
	SourceCAPEC        = "capec"
	SourceDebian       = "debian"
	SourceVulnCheck    = "vulncheck"
	SourceIOC          = "ioc"
	SourceAttackMatrix  = "attack_matrix"
	SourceAttackDomains = "attack_domains"
	SourceControls      = "controls"
	SourceD3fendMap     = "d3fend_map"
	SourceGHSA          = "ghsa"
)

// ghsaMaxPages bounds the GHSA ingest (100 advisories/page) to the most recent
// reviewed advisories; the feed refreshes periodically for newer ones.
const ghsaMaxPages = 20

// SyncGHSA ingests recent GitHub Security Advisories. Needs a GitHub token.
func (e *Enrichment) SyncGHSA(ctx context.Context, token string) error {
	return e.snapshotRun(ctx, SourceGHSA, func(ctx context.Context) (int, int, int, error) {
		advs, err := ghsa.Fetch(ctx, e.http, token, ghsaMaxPages)
		if err != nil {
			return 0, 0, 0, err
		}
		rows := make([]db.Advisory, len(advs))
		for i, a := range advs {
			rows[i] = db.Advisory{
				GHSAID: a.GHSAID, CVEID: a.CVEID, Summary: a.Summary, Severity: a.Severity,
				Published: a.Published, URL: a.URL, Ecosystems: a.Ecosystems, Packages: a.Packages, CWEIDs: a.CWEIDs,
			}
		}
		ins, upd, err := e.store.UpsertAdvisories(ctx, rows)
		return ins, upd, 0, err
	})
}

// SyncAttackMatrix ingests the full MITRE ATT&CK Enterprise knowledge base —
// tactics, techniques, groups, software, mitigations, campaigns and data sources.
func (e *Enrichment) SyncAttackMatrix(ctx context.Context) error {
	return e.snapshotRun(ctx, SourceAttackMatrix, func(ctx context.Context) (int, int, int, error) {
		kb, err := attack.Enterprise(ctx, e.http)
		if err != nil {
			return 0, 0, 0, err
		}
		out := db.AttackKB{}
		for _, t := range kb.Tactics {
			out.Tactics = append(out.Tactics, db.AttackTactic{ID: t.ID, Name: t.Name, Shortname: t.Shortname, Description: t.Description, URL: t.URL, Order: t.Order})
		}
		for _, t := range kb.Techniques {
			mits, _ := json.Marshal(t.Mitigations)
			out.Techniques = append(out.Techniques, db.AttackTechnique{
				ID: t.ID, Name: t.Name, Description: t.Description, Tactics: t.Tactics, IsSub: t.IsSub, Parent: t.Parent, URL: t.URL,
				Detection: t.Detection, Platforms: t.Platforms, Mitigations: mits, Groups: t.Groups, Software: t.Software, DataSources: t.DataSources,
			})
		}
		for _, g := range kb.Groups {
			out.Groups = append(out.Groups, db.AttackGroup{ID: g.ID, Name: g.Name, Description: g.Description, URL: g.URL, Aliases: g.Aliases, Techniques: g.Techniques, Software: g.Software})
		}
		for _, s := range kb.Software {
			out.Software = append(out.Software, db.AttackSoftware{ID: s.ID, Name: s.Name, Type: s.Type, Description: s.Description, URL: s.URL, Aliases: s.Aliases, Platforms: s.Platforms, Techniques: s.Techniques, Groups: s.Groups})
		}
		for _, m := range kb.Mitigations {
			out.Mitigations = append(out.Mitigations, db.AttackMitigation{ID: m.ID, Name: m.Name, Description: m.Description, URL: m.URL, Techniques: m.Techniques})
		}
		for _, c := range kb.Campaigns {
			out.Campaigns = append(out.Campaigns, db.AttackCampaign{ID: c.ID, Name: c.Name, Description: c.Description, URL: c.URL, Aliases: c.Aliases, FirstSeen: c.FirstSeen, LastSeen: c.LastSeen, Techniques: c.Techniques, Groups: c.Groups, Software: c.Software})
		}
		for _, d := range kb.DataSources {
			out.DataSources = append(out.DataSources, db.AttackDataSource{ID: d.ID, Name: d.Name, Description: d.Description, URL: d.URL, Platforms: d.Platforms})
		}
		nt, nq, err := e.store.ReplaceAttackKB(ctx, out)
		return nt, nq, 0, err
	})
}

// SyncD3fendMap crawls the D3FEND API for the defensive techniques that counter
// each (top-level) Enterprise ATT&CK technique.
func (e *Enrichment) SyncD3fendMap(ctx context.Context) error {
	return e.snapshotRun(ctx, SourceD3fendMap, func(ctx context.Context) (int, int, int, error) {
		ids, err := e.store.EnterpriseTopTechniqueIDs(ctx)
		if err != nil {
			return 0, 0, 0, err
		}
		if len(ids) == 0 {
			return 0, 0, 0, nil // ATT&CK not ingested yet; next run
		}
		maps, err := d3fendmap.Fetch(ctx, e.http, ids)
		if err != nil {
			return 0, 0, 0, err
		}
		rows := make([]db.AttackD3fendRow, len(maps))
		for i, m := range maps {
			rows[i] = db.AttackD3fendRow{TechniqueID: m.TechniqueID, D3fendID: m.D3fendID, D3fendName: m.D3fendName}
		}
		return e.store.ReplaceAttackD3fend(ctx, rows)
	})
}

// SyncControls ingests the ATT&CK→NIST 800-53 control mappings.
func (e *Enrichment) SyncControls(ctx context.Context) error {
	return e.snapshotRun(ctx, SourceControls, func(ctx context.Context) (int, int, int, error) {
		ms, err := controls.Fetch(ctx, e.http)
		if err != nil {
			return 0, 0, 0, err
		}
		rows := make([]db.ControlRow, len(ms))
		for i, m := range ms {
			rows[i] = db.ControlRow{ControlID: m.ControlID, ControlName: m.ControlName, Family: m.Family, TechniqueID: m.TechniqueID, TechniqueName: m.TechniqueName}
		}
		return e.store.ReplaceAttackControls(ctx, rows)
	})
}

// SyncAttackDomains ingests the non-Enterprise ATT&CK matrices (ICS and Mobile) —
// their tactics and techniques only — into the domain-scoped tables.
func (e *Enrichment) SyncAttackDomains(ctx context.Context) error {
	return e.snapshotRun(ctx, SourceAttackDomains, func(ctx context.Context) (int, int, int, error) {
		total := 0
		for _, d := range []struct{ name, url string }{
			{"ics", attack.ICSURL},
			{"mobile", attack.MobileURL},
		} {
			kb, err := attack.Fetch(ctx, e.http, d.url)
			if err != nil {
				return 0, 0, 0, err
			}
			var tactics []db.DomainTacticRow
			for _, t := range kb.Tactics {
				tactics = append(tactics, db.DomainTacticRow{ID: t.ID, Name: t.Name, Shortname: t.Shortname, Order: t.Order})
			}
			var techs []db.DomainTechniqueRow
			for _, t := range kb.Techniques {
				techs = append(techs, db.DomainTechniqueRow{ID: t.ID, Name: t.Name, Description: t.Description, Tactics: t.Tactics, IsSub: t.IsSub, Parent: t.Parent, URL: t.URL, Platforms: t.Platforms})
			}
			if err := e.store.ReplaceDomainMatrix(ctx, d.name, tactics, techs); err != nil {
				return 0, 0, 0, err
			}
			total += len(techs)
		}
		return total, 0, 0, nil
	})
}

// SyncIOC ingests threat-intelligence indicators from the public abuse.ch feeds
// and upserts them. It needs the abuse.ch Auth-Key; without it, nothing runs.
func (e *Enrichment) SyncIOC(ctx context.Context, authKey string) error {
	return e.snapshotRun(ctx, SourceIOC, func(ctx context.Context) (int, int, int, error) {
		inds, err := ioc.Fetch(ctx, e.http, authKey)
		if err != nil {
			return 0, 0, 0, err
		}
		rows := make([]db.IOC, len(inds))
		for i, in := range inds {
			rows[i] = db.IOC{
				Type: in.Type, Value: in.Value, Source: in.Source, ThreatType: in.ThreatType,
				Malware: in.Malware, Confidence: in.Confidence, Reference: in.Reference,
				FirstSeen: in.FirstSeen, LastSeen: in.LastSeen,
			}
		}
		ins, upd, err := e.store.UpsertIOCs(ctx, rows)
		return ins, upd, 0, err
	})
}

// snapshotRun wraps a snapshot sync: fetch, replace, record the run time
// as the cursor.
func (e *Enrichment) snapshotRun(ctx context.Context, source string, replace func(context.Context) (int, int, int, error)) error {
	return e.runner.Run(ctx, source, e.snapshotPlan(source), func(ctx context.Context, run *Run) error {
		var err error
		if run.Inserted, run.Updated, run.Deleted, err = replace(ctx); err != nil {
			return err
		}
		return e.store.SetSyncCursor(ctx, source, time.Now().UTC().Format(time.RFC3339))
	})
}

func (e *Enrichment) SyncEUVD(ctx context.Context) error {
	return e.snapshotRun(ctx, SourceEUVD, func(ctx context.Context) (int, int, int, error) {
		entries, err := euvd.Fetch(ctx, e.http)
		if err != nil {
			return 0, 0, 0, err
		}
		rows := make([]db.EUVDRow, len(entries))
		for i, en := range entries {
			rows[i] = db.EUVDRow{CVEID: en.CVEID, EUVDID: en.EUVDID, ExploitedSince: en.ExploitedSince, Description: en.Description}
		}
		return e.store.ReplaceEUVD(ctx, rows)
	})
}

func (e *Enrichment) SyncAttack(ctx context.Context) error {
	return e.snapshotRun(ctx, SourceAttack, func(ctx context.Context) (int, int, int, error) {
		ms, err := attack.KEVMappings(ctx, e.http)
		if err != nil {
			return 0, 0, 0, err
		}
		rows := make([]db.AttackRow, len(ms))
		for i, m := range ms {
			rows[i] = db.AttackRow{CVEID: m.CVEID, TechniqueID: m.TechniqueID, MappingType: m.MappingType, TechniqueName: m.TechniqueName,
				CapabilityGroup: m.CapabilityGroup, Comments: m.Comments, Refs: m.References}
		}
		return e.store.ReplaceAttackMappings(ctx, rows)
	})
}

func (e *Enrichment) SyncCAPEC(ctx context.Context) error {
	return e.snapshotRun(ctx, SourceCAPEC, func(ctx context.Context) (int, int, int, error) {
		ps, err := attack.CAPEC(ctx, e.http)
		if err != nil {
			return 0, 0, 0, err
		}
		rows := make([]db.CAPECRow, len(ps))
		for i, p := range ps {
			techniques := p.Attack
			if techniques == nil {
				techniques = []attack.Technique{}
			}
			rows[i] = db.CAPECRow{ID: p.ID, Name: p.Name, Abstraction: p.Abstraction, Likelihood: p.Likelihood, Severity: p.Severity,
				Description: p.Description, Prerequisites: p.Prerequisites, ExecutionFlow: p.ExecutionFlow, Indicators: p.Indicators,
				Mitigations: p.Mitigations, CWEs: p.CWEs, Attack: techniques}
		}
		return e.store.ReplaceCAPEC(ctx, rows)
	})
}

func (e *Enrichment) SyncDebian(ctx context.Context) error {
	return e.snapshotRun(ctx, SourceDebian, func(ctx context.Context) (int, int, int, error) {
		st, err := debian.Fetch(ctx, e.http)
		if err != nil {
			return 0, 0, 0, err
		}
		rows := make([]db.DebianRow, len(st))
		for i, s := range st {
			rows[i] = db.DebianRow{CVEID: s.CVEID, Package: s.Package, Release: s.Release, Status: s.Status, FixedVersion: s.FixedVersion, Urgency: s.Urgency}
		}
		return e.store.ReplaceDebian(ctx, rows)
	})
}

// SyncVulnCheck snapshots VulnCheck KEV; it needs a (free) API token.
func (e *Enrichment) SyncVulnCheck(ctx context.Context, token string) error {
	return e.snapshotRun(ctx, SourceVulnCheck, func(ctx context.Context) (int, int, int, error) {
		entries, err := vulncheck.Fetch(ctx, e.http, token)
		if err != nil {
			return 0, 0, 0, err
		}
		rows := make([]db.VulnCheckRow, len(entries))
		for i, en := range entries {
			rows[i] = db.VulnCheckRow{CVEID: en.CVEID, Name: en.Name, Vendor: en.Vendor, Product: en.Product, DateAdded: en.DateAdded,
				Ransomware: en.Ransomware, Canary: en.Canary, Reported: en.Reported, XDB: en.XDB}
		}
		return e.store.ReplaceVulnCheckKEV(ctx, rows)
	})
}
