package assets

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sbom"
)

// The inventory document: one or more clients with their accounts, assets,
// relations and SBOMs. `pahredar inventory import`, the client page's
// Import and Export all use this shape, so an export loads back unchanged.
// Importing is idempotent: clients match on slug, accounts on name, assets
// on kind+value; changed fields land in each asset's history; an SBOM is
// skipped when the asset already has one with that version.

type InvFile struct {
	Clients []InvClient `json:"clients"`
}

type InvClient struct {
	Slug         string            `json:"slug"`
	Name         string            `json:"name"`
	Notes        string            `json:"notes"`
	Profile      *db.ClientProfile `json:"profile,omitempty"`
	ConfirmSteps []string          `json:"confirm_steps,omitempty"`
	Accounts     []db.AccountIn    `json:"accounts"`
	Assets       []InvAsset        `json:"assets"`
	Relations    []InvRelation     `json:"relations"`
	SBOMs        []InvSBOM         `json:"sboms,omitempty"`
	// Export only: the SBOMs held per asset (their components stay in Pahredar).
	SBOMSummaries []InvSBOMSummary `json:"sbom_summaries,omitempty"`
}

type InvAsset struct {
	Ref     string `json:"ref"`
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	Account string `json:"account,omitempty"`
	db.AssetDoc
}

type InvRelation struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
	Note string `json:"note,omitempty"`
}

type InvSBOM struct {
	Asset   string `json:"asset"`
	File    string `json:"file"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source"`
}

type InvSBOMSummary struct {
	Asset      string `json:"asset"`
	Name       string `json:"name"`
	Version    string `json:"version"`
	Source     string `json:"source"`
	Created    string `json:"created"`
	Components int    `json:"components"`
	Vulnerable int    `json:"vulnerable"`
}

type ImportResult struct {
	ClientID  int64 `json:"client_id"`
	Accounts  int   `json:"accounts"`
	Assets    int   `json:"assets"`
	New       int   `json:"new"`
	Relations int   `json:"relations"`
	SBOMs     int   `json:"sboms_added"`
}

// ImportClient loads one client. readFile reads an SBOM file named in the
// document; nil skips SBOM files (the web import takes no files).
func ImportClient(ctx context.Context, store *db.Store, hc *http.Client, c InvClient, actor string, readFile func(string) ([]byte, error)) (*ImportResult, error) {
	cid, err := store.EnsureClient(ctx, c.Slug, c.Name, c.Notes)
	if err != nil {
		return nil, fmt.Errorf("client %s: %w", c.Slug, err)
	}
	res := &ImportResult{ClientID: cid}
	if c.Profile != nil {
		p := *c.Profile
		p.Name, p.Notes = c.Name, c.Notes
		if p.Status == "" {
			p.Status = "onboarding"
		}
		if _, err := store.UpdateClientProfile(ctx, cid, p); err != nil {
			return nil, fmt.Errorf("client %s profile: %w", c.Slug, err)
		}
	}
	accounts := map[string]int64{}
	for _, a := range c.Accounts {
		if strings.TrimSpace(a.Name) == "" {
			return nil, fmt.Errorf("an account has no name")
		}
		if !accountKinds[a.Kind] && a.Kind != "" {
			return nil, fmt.Errorf("account %s: kind must be cloud, onprem or saas", a.Name)
		}
		id, err := store.UpsertAccount(ctx, cid, a)
		if err != nil {
			return nil, fmt.Errorf("account %s: %w", a.Name, err)
		}
		accounts[a.Name] = id
	}
	res.Accounts = len(accounts)
	refs := map[string]int64{}
	for _, a := range c.Assets {
		if !validKinds[a.Kind] || strings.TrimSpace(a.Value) == "" {
			return nil, fmt.Errorf("asset %q: a known kind and a value are required", a.Ref)
		}
		if a.Account != "" {
			id, ok := accounts[a.Account]
			if !ok {
				return nil, fmt.Errorf("asset %s: unknown account %q", a.Ref, a.Account)
			}
			a.AccountID = &id
		} else {
			a.AccountID = nil
		}
		id, isNew, err := store.UpsertInventoryAsset(ctx, cid, a.Kind, a.Value, a.AssetDoc, "import", actor)
		if err != nil {
			return nil, fmt.Errorf("asset %s: %w", a.Ref, err)
		}
		if isNew {
			res.New++
		}
		refs[a.Ref] = id
	}
	res.Assets = len(refs)
	for _, r := range c.Relations {
		from, ok1 := refs[r.From]
		to, ok2 := refs[r.To]
		if !ok1 || !ok2 || !relationKinds[r.Kind] || from == to {
			return nil, fmt.Errorf("relation %s -%s-> %s: unknown ref or kind", r.From, r.Kind, r.To)
		}
		if err := store.AddAssetRelation(ctx, from, to, r.Kind, r.Note, actor); err != nil {
			return nil, err
		}
	}
	res.Relations = len(c.Relations)
	for _, step := range c.ConfirmSteps {
		if err := store.SetClientStep(ctx, cid, step, true, actor); err != nil {
			return nil, err
		}
	}
	for _, b := range c.SBOMs {
		if readFile == nil {
			break
		}
		aid, ok := refs[b.Asset]
		if !ok {
			return nil, fmt.Errorf("sbom: unknown asset ref %q", b.Asset)
		}
		have, err := store.HasAssetSBOM(ctx, aid, b.Version)
		if err != nil {
			return nil, err
		}
		if have {
			continue
		}
		body, err := readFile(b.File)
		if err != nil {
			return nil, err
		}
		if _, err := sbom.Import(ctx, store, hc, body, &cid, &aid, b.Name, b.Version, b.Source); err != nil {
			return nil, fmt.Errorf("sbom %s: %w", b.File, err)
		}
		res.SBOMs++
	}
	_ = store.LogClientEvent(ctx, cid, actor, "import", fmt.Sprintf("Imported %d accounts, %d assets (%d new), %d relations, %d SBOMs", res.Accounts, res.Assets, res.New, res.Relations, res.SBOMs), res)
	return res, nil
}

// ExportClient writes a client as an inventory document.
func ExportClient(ctx context.Context, store *db.Store, clientID int64) (*InvClient, error) {
	c, err := store.GetClient(ctx, clientID)
	if err != nil {
		return nil, err
	}
	accs, err := store.ListAccounts(ctx, false, []int64{clientID})
	if err != nil {
		return nil, err
	}
	all, err := store.ListAssets(ctx, false, []int64{clientID})
	if err != nil {
		return nil, err
	}
	rels, err := store.ClientRelations(ctx, false, []int64{clientID})
	if err != nil {
		return nil, err
	}
	accName := map[int64]string{}
	out := &InvClient{Slug: c.Slug, Name: c.Name, Notes: c.Notes, Accounts: []db.AccountIn{}, Assets: []InvAsset{}, Relations: []InvRelation{}, SBOMSummaries: []InvSBOMSummary{},
		Profile: &db.ClientProfile{Name: c.Name, Notes: c.Notes, Engagement: c.Engagement, ContactName: c.ContactName, ContactEmail: c.ContactEmail, Scope: c.Scope, StartedOn: c.StartedOn, Status: c.Status}}
	for _, a := range accs {
		accName[a.ID] = a.Name
		out.Accounts = append(out.Accounts, db.AccountIn{Name: a.Name, Kind: a.Kind, Provider: a.Provider, ExternalID: a.ExternalID, Region: a.Region, Description: a.Description, Attrs: a.Attrs})
	}
	ref := func(id int64) string { return fmt.Sprintf("a%d", id) }
	for _, a := range all {
		ia := InvAsset{Ref: ref(a.ID), Kind: a.Kind, Value: a.Value, AssetDoc: db.AssetDoc{Label: a.Label, Description: a.Description, Environment: a.Environment,
			Owner: a.Owner, Criticality: a.Criticality, Status: a.Status, Tags: a.Tags, Attrs: a.Attrs, Notes: a.Notes}}
		if a.AccountID != nil {
			ia.Account = accName[*a.AccountID]
		}
		out.Assets = append(out.Assets, ia)
		sboms, err := store.AssetSBOMs(ctx, a.ID)
		if err != nil {
			return nil, err
		}
		for _, b := range sboms {
			out.SBOMSummaries = append(out.SBOMSummaries, InvSBOMSummary{Asset: ref(a.ID), Name: b.Name, Version: b.Version, Source: b.Source, Created: b.CreatedAt, Components: b.ComponentCount, Vulnerable: b.VulnerableCount})
		}
	}
	for _, r := range rels {
		out.Relations = append(out.Relations, InvRelation{From: ref(r.FromID), To: ref(r.ToID), Kind: r.Kind})
	}
	var steps map[string]any
	if len(c.Steps) > 0 {
		_ = jsonUnmarshal(c.Steps, &steps)
	}
	for k := range steps {
		out.ConfirmSteps = append(out.ConfirmSteps, k)
	}
	return out, nil
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
