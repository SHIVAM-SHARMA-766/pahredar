package syncer

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/cverecord"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/asvs"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/car"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/csf"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/cwe"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/d3fend"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/epss"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/exploits"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/frameworks"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/kev"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/masvs"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/opencre"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sources/wstg"
)

const (
	SourceKEV        = "kev"
	SourceEPSS       = "epss"
	SourceStats      = "stats"
	SourceCWE        = "cwe"
	SourceD3fend     = "d3fend"
	SourceASVS       = "asvs"
	SourceOpenCRE    = "opencre"
	SourceCSF        = "csf"
	SourceCAR        = "car"
	SourceMASVS      = "masvs"
	SourceWSTG       = "wstg"
	SourceFrameworks = "frameworks"
)

// StatsInputs are the sources whose changes make the vendor/product stats
// stale.
var StatsInputs = []string{SourceCVEList, SourceNVD, SourceKEV}

// Enrichment runs the snapshot sources: each run downloads the whole feed
// and makes the stored rows equal to it.
type Enrichment struct {
	http   *http.Client
	store  *db.Store
	runner *Runner
}

func NewEnrichment(client *http.Client, store *db.Store, runner *Runner) *Enrichment {
	return &Enrichment{http: client, store: store, runner: runner}
}

// snapshotPlan is a bootstrap until the source has succeeded once.
func (e *Enrichment) snapshotPlan(source string) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		_, found, err := e.store.SyncCursor(ctx, source)
		if err != nil {
			return "", err
		}
		if !found {
			return KindBootstrap, nil
		}
		return KindIncremental, nil
	}
}

func (e *Enrichment) SyncKEV(ctx context.Context) error {
	return e.runner.Run(ctx, SourceKEV, e.snapshotPlan(SourceKEV), func(ctx context.Context, run *Run) error {
		cat, err := kev.Fetch(ctx, e.http)
		if err != nil {
			return err
		}
		rows := make([]db.KEVRow, 0, len(cat.Vulnerabilities))
		seen := map[string]bool{}
		for _, v := range cat.Vulnerabilities {
			if !cverecord.IDPattern.MatchString(v.CVEID) || seen[v.CVEID] {
				slog.Warn("skipping KEV entry", "cve", v.CVEID)
				continue
			}
			seen[v.CVEID] = true
			added, err := kev.ParseDate(v.DateAdded)
			if err != nil || added == nil {
				return fmt.Errorf("KEV %s: bad dateAdded %q", v.CVEID, v.DateAdded)
			}
			due, err := kev.ParseDate(v.DueDate)
			if err != nil {
				return fmt.Errorf("KEV %s: bad dueDate %q", v.CVEID, v.DueDate)
			}
			rows = append(rows, db.KEVRow{
				CVEID: v.CVEID, VendorProject: v.VendorProject, Product: v.Product,
				VulnerabilityName: v.VulnerabilityName, ShortDescription: v.ShortDescription,
				RequiredAction: v.RequiredAction, DateAdded: *added, DueDate: due,
				KnownRansomwareUse: v.KnownRansomwareCampaignUse, ForensicTriage: v.ForensicTriage, Notes: v.Notes,
			})
		}
		run.Inserted, run.Updated, run.Deleted, err = e.store.ReplaceKEV(ctx, rows)
		if err != nil {
			return err
		}
		return e.store.SetSyncCursor(ctx, SourceKEV, cat.Version)
	})
}

// SyncEPSS loads the day's scores. The cursor is the score date; a run that
// finds the same date again does nothing.
func (e *Enrichment) SyncEPSS(ctx context.Context) error {
	return e.runner.Run(ctx, SourceEPSS, e.snapshotPlan(SourceEPSS), func(ctx context.Context, run *Run) error {
		date, scores, err := epss.Fetch(ctx, e.http)
		if err != nil {
			return err
		}
		day := date.Format(dayLayout)
		if cur, found, err := e.store.SyncCursor(ctx, SourceEPSS); err != nil {
			return err
		} else if found && cur == day {
			slog.Info("epss unchanged", "score_date", day)
			return nil
		}
		rows := make([]db.EPSSRow, len(scores))
		for i, s := range scores {
			rows[i] = db.EPSSRow{CVEID: s.CVEID, Score: s.Score, Percentile: s.Percentile}
		}
		// Counters: updated = current scores loaded, inserted = history rows added.
		run.Updated, run.Inserted, err = e.store.ReplaceEPSS(ctx, date, rows)
		if err != nil {
			return err
		}
		return e.store.SetSyncCursor(ctx, SourceEPSS, day)
	})
}

// SyncExploits refreshes one exploit index (see exploits.Fetchers).
func (e *Enrichment) SyncExploits(ctx context.Context, source string) error {
	fetchFn, ok := exploits.Fetchers[source]
	if !ok {
		return fmt.Errorf("unknown exploit source %q", source)
	}
	return e.runner.Run(ctx, source, e.snapshotPlan(source), func(ctx context.Context, run *Run) error {
		entries, err := fetchFn(ctx, e.http)
		if err != nil {
			return err
		}
		rows := make([]db.ExploitRow, len(entries))
		for i, en := range entries {
			rows[i] = db.ExploitRow{CVEID: en.CVEID, SourceRef: en.SourceRef, Title: en.Title, URL: en.URL, PublishedAt: en.PublishedAt, Meta: en.Meta}
		}
		run.Inserted, run.Updated, run.Deleted, err = e.store.ReplaceExploits(ctx, source, rows)
		if err != nil {
			return err
		}
		return e.store.SetSyncCursor(ctx, source, time.Now().UTC().Format(time.RFC3339))
	})
}

// RefreshStats recomputes the vendor/product aggregates. It is scheduled
// like a source so it shares locking, run logging, and retries.
func (e *Enrichment) RefreshStats(ctx context.Context) error {
	return e.runner.Run(ctx, SourceStats, e.snapshotPlan(SourceStats), func(ctx context.Context, run *Run) error {
		if err := e.store.RefreshStats(ctx); err != nil {
			return err
		}
		if err := e.store.RefreshCWECounts(ctx); err != nil {
			return err
		}
		return e.store.SetSyncCursor(ctx, SourceStats, time.Now().UTC().Format(time.RFC3339))
	})
}

// SyncASVS refreshes the OWASP ASVS requirement catalogue.
func (e *Enrichment) SyncASVS(ctx context.Context) error {
	return e.runner.Run(ctx, SourceASVS, e.snapshotPlan(SourceASVS), func(ctx context.Context, run *Run) error {
		reqs, err := asvs.Fetch(ctx, e.http)
		if err != nil {
			return err
		}
		rows := make([]db.ASVSRow, len(reqs))
		for i, r := range reqs {
			rows[i] = db.ASVSRow{ReqID: r.ReqID, ChapterID: r.ChapterID, ChapterName: r.ChapterName, SectionID: r.SectionID, SectionName: r.SectionName, Description: r.Description, Level: r.Level, Order: i}
		}
		run.Inserted, run.Updated, run.Deleted, err = e.store.ReplaceASVS(ctx, rows)
		if err != nil {
			return err
		}
		return e.store.SetSyncCursor(ctx, SourceASVS, time.Now().UTC().Format(time.RFC3339))
	})
}

// SyncCAR refreshes the MITRE Cyber Analytics Repository (detection analytics).
func (e *Enrichment) SyncCAR(ctx context.Context) error {
	return e.runner.Run(ctx, SourceCAR, e.snapshotPlan(SourceCAR), func(ctx context.Context, run *Run) error {
		analytics, err := car.Fetch(ctx, e.http)
		if err != nil {
			return err
		}
		rows := make([]db.CARRow, len(analytics))
		for i, a := range analytics {
			f, _ := json.Marshal(a.Fields)
			tq, _ := json.Marshal(a.Techniques)
			rows[i] = db.CARRow{ID: a.ID, Title: a.Title, Fields: f, Techniques: tq, Order: i}
		}
		run.Inserted, run.Updated, run.Deleted, err = e.store.ReplaceCAR(ctx, rows)
		if err != nil {
			return err
		}
		return e.store.SetSyncCursor(ctx, SourceCAR, time.Now().UTC().Format(time.RFC3339))
	})
}

// SyncMASVS refreshes the OWASP MASVS controls.
func (e *Enrichment) SyncMASVS(ctx context.Context) error {
	return e.runner.Run(ctx, SourceMASVS, e.snapshotPlan(SourceMASVS), func(ctx context.Context, run *Run) error {
		cs, err := masvs.Fetch(ctx, e.http)
		if err != nil {
			return err
		}
		rows := make([]db.MASVSRow, len(cs))
		for i, c := range cs {
			rows[i] = db.MASVSRow{ID: c.ID, GroupID: c.GroupID, GroupTitle: c.GroupTitle, Statement: c.Statement, Description: c.Description, Order: c.Order}
		}
		run.Inserted, run.Updated, run.Deleted, err = e.store.ReplaceMASVS(ctx, rows)
		if err != nil {
			return err
		}
		return e.store.SetSyncCursor(ctx, SourceMASVS, time.Now().UTC().Format(time.RFC3339))
	})
}

// SyncWSTG refreshes the OWASP WSTG checklist.
func (e *Enrichment) SyncWSTG(ctx context.Context) error {
	return e.runner.Run(ctx, SourceWSTG, e.snapshotPlan(SourceWSTG), func(ctx context.Context, run *Run) error {
		ts, err := wstg.Fetch(ctx, e.http)
		if err != nil {
			return err
		}
		rows := make([]db.WSTGRow, len(ts))
		for i, t := range ts {
			obj, _ := json.Marshal(t.Objectives)
			rows[i] = db.WSTGRow{ID: t.ID, Category: t.Category, CategoryID: t.CategoryID, Name: t.Name, Reference: t.Reference, Objectives: obj, Order: t.Order}
		}
		run.Inserted, run.Updated, run.Deleted, err = e.store.ReplaceWSTG(ctx, rows)
		if err != nil {
			return err
		}
		return e.store.SetSyncCursor(ctx, SourceWSTG, time.Now().UTC().Format(time.RFC3339))
	})
}

// SyncCSF refreshes the NIST CSF 2.0 Core catalogue.
func (e *Enrichment) SyncCSF(ctx context.Context) error {
	return e.runner.Run(ctx, SourceCSF, e.snapshotPlan(SourceCSF), func(ctx context.Context, run *Run) error {
		els, err := csf.Fetch(ctx, e.http)
		if err != nil {
			return err
		}
		rows := make([]db.CSFRow, len(els))
		for i, x := range els {
			rows[i] = db.CSFRow{ID: x.ID, Kind: x.Kind, Parent: x.Parent, Func: x.Func, Title: x.Title, Body: x.Text, Order: x.Order}
		}
		run.Inserted, run.Updated, run.Deleted, err = e.store.ReplaceCSF(ctx, rows)
		if err != nil {
			return err
		}
		return e.store.SetSyncCursor(ctx, SourceCSF, time.Now().UTC().Format(time.RFC3339))
	})
}

// SyncFrameworks refreshes the security frameworks in the Standards explorer:
// NIST 800-53, 800-171 and the SSDF from NIST's OSCAL catalogs, plus the
// embedded CISA CPG and framework-summary data.
func (e *Enrichment) SyncFrameworks(ctx context.Context) error {
	return e.runner.Run(ctx, SourceFrameworks, e.snapshotPlan(SourceFrameworks), func(ctx context.Context, run *Run) error {
		all, fetchErr := frameworks.Fetch(ctx, e.http)
		for _, m := range frameworks.Registry {
			cs, ok := all[m.ID]
			if !ok {
				continue // not fetched this time: keep what is stored
			}
			rows := make([]db.FrameworkControlRow, len(cs))
			for i, c := range cs {
				refs, _ := json.Marshal(c.Refs)
				attrs, _ := json.Marshal(c.Attrs)
				rows[i] = db.FrameworkControlRow{Framework: m.ID, ID: c.ID, Parent: c.Parent, Kind: c.Kind, Title: c.Title,
					Statement: c.Statement, Guidance: c.Guidance, Practice: c.Practice, Related: c.Related, Refs: refs, Attrs: attrs, Order: c.Order}
			}
			n, err := e.store.ReplaceFramework(ctx, m.ID, rows)
			if err != nil {
				return fmt.Errorf("%s: %w", m.ID, err)
			}
			run.Inserted += n
		}
		if fetchErr != nil {
			return fetchErr // the others are stored; the run still shows what failed
		}
		return e.store.SetSyncCursor(ctx, SourceFrameworks, time.Now().UTC().Format(time.RFC3339))
	})
}

// SyncOpenCRE crawls OpenCRE and stores the topics that carry standard links.
func (e *Enrichment) SyncOpenCRE(ctx context.Context) error {
	return e.runner.Run(ctx, SourceOpenCRE, e.snapshotPlan(SourceOpenCRE), func(ctx context.Context, run *Run) error {
		topics, err := opencre.Fetch(ctx, e.http)
		if err != nil {
			return err
		}
		rows := make([]db.OpenCRERow, len(topics))
		for i, t := range topics {
			std, _ := json.Marshal(t.Standards)
			rows[i] = db.OpenCRERow{ID: t.ID, Name: t.Name, Group: t.Group, Standards: std}
		}
		run.Inserted, run.Updated, run.Deleted, err = e.store.ReplaceOpenCRE(ctx, rows)
		if err != nil {
			return err
		}
		return e.store.SetSyncCursor(ctx, SourceOpenCRE, time.Now().UTC().Format(time.RFC3339))
	})
}

// SyncD3fend refreshes the MITRE D3FEND defensive-technique taxonomy.
func (e *Enrichment) SyncD3fend(ctx context.Context) error {
	return e.runner.Run(ctx, SourceD3fend, e.snapshotPlan(SourceD3fend), func(ctx context.Context, run *Run) error {
		ts, err := d3fend.Fetch(ctx, e.http)
		if err != nil {
			return err
		}
		rows := make([]db.D3fendRow, len(ts))
		for i, t := range ts {
			rows[i] = db.D3fendRow{ID: t.ID, Name: t.Name, Tactic: t.Tactic, Parent: t.Parent, IsBranch: t.IsBranch, Definition: t.Definition}
		}
		run.Inserted, run.Updated, run.Deleted, err = e.store.ReplaceD3fend(ctx, rows)
		if err != nil {
			return err
		}
		return e.store.SetSyncCursor(ctx, SourceD3fend, time.Now().UTC().Format(time.RFC3339))
	})
}

// SyncCWE refreshes CWE names from MITRE.
func (e *Enrichment) SyncCWE(ctx context.Context) error {
	return e.runner.Run(ctx, SourceCWE, e.snapshotPlan(SourceCWE), func(ctx context.Context, run *Run) error {
		ws, err := cwe.Fetch(ctx, e.http)
		if err != nil {
			return err
		}
		rows := make([]db.CWERow, len(ws))
		for i, w := range ws {
			detail, _ := json.Marshal(map[string]any{
				"status":       w.Status,
				"abstraction":  w.Abstraction,
				"extended":     w.Extended,
				"likelihood":   w.Likelihood,
				"alternates":   w.Alternates,
				"consequences": w.Consequence,
				"detection":    w.Detection,
				"mitigations":  w.Mitigation,
				"demos":        w.Demos,
				"observed":     w.Observed,
				"related":      w.Related,
				"has_diagram":  w.Diagram != "",
			})
			rows[i] = db.CWERow{ID: w.ID, Name: w.Name, Description: w.Description, Detail: detail}
		}
		run.Inserted, run.Updated, run.Deleted, err = e.store.ReplaceCWE(ctx, rows)
		if err != nil {
			return err
		}
		if err := e.syncCWEDiagrams(ctx, ws); err != nil {
			slog.WarnContext(ctx, "cwe diagram sync incomplete", "err", err)
		}
		return e.store.SetSyncCursor(ctx, SourceCWE, time.Now().UTC().Format(time.RFC3339))
	})
}

// syncCWEDiagrams downloads the illustration PNGs for weaknesses that have one
// and that we are not already storing, so the knowledge base keeps the diagrams
// locally. Missing or failed downloads are logged, never fatal — the weakness
// text is already saved.
func (e *Enrichment) syncCWEDiagrams(ctx context.Context, ws []cwe.Weakness) error {
	have, err := e.store.ExistingCWEDiagramIDs(ctx)
	if err != nil {
		return err
	}
	var fetched, failed int
	for _, w := range ws {
		if w.Diagram == "" || have[w.ID] {
			continue
		}
		url := cwe.DiagramURL(w.Diagram)
		img, ct, err := e.fetchImage(ctx, url)
		if err != nil {
			failed++
			continue
		}
		if err := e.store.UpsertCWEDiagram(ctx, w.ID, img, ct); err != nil {
			failed++
			continue
		}
		fetched++
	}
	slog.InfoContext(ctx, "cwe diagrams synced", "fetched", fetched, "failed", failed, "already", len(have))
	if failed > 0 {
		return fmt.Errorf("%d diagram downloads failed", failed)
	}
	return nil
}

func (e *Enrichment) fetchImage(ctx context.Context, url string) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", err
	}
	resp, err := e.http.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	img, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, "", err
	}
	if len(img) == 0 {
		return nil, "", fmt.Errorf("empty image at %s", url)
	}
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "image/png"
	}
	return img, ct, nil
}
