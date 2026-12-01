package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/assets"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/config"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/jobs"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sbom"
)

// inventory import <file.json> loads clients, their accounts, assets,
// relations and SBOMs from one document. It is idempotent: clients match on
// slug, accounts on name, assets on kind+value; changed fields are recorded
// in each asset's history; an SBOM is skipped when the asset already has one
// with the same version. SBOM file paths are relative to the document.

type invFile struct {
	Clients []invClient `json:"clients"`
}

type invClient struct {
	Slug         string            `json:"slug"`
	Name         string            `json:"name"`
	Notes        string            `json:"notes"`
	Profile      *db.ClientProfile `json:"profile"`       // engagement, contact, scope, started_on, status
	ConfirmSteps []string          `json:"confirm_steps"` // hand-confirmed onboarding steps (access, monitoring)
	Accounts     []db.AccountIn    `json:"accounts"`
	Assets       []invAsset        `json:"assets"`
	Relations    []struct {
		From string `json:"from"`
		To   string `json:"to"`
		Kind string `json:"kind"`
		Note string `json:"note"`
	} `json:"relations"`
	SBOMs []struct {
		Asset   string `json:"asset"`
		File    string `json:"file"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Source  string `json:"source"`
	} `json:"sboms"`
}

type invAsset struct {
	Ref     string `json:"ref"`
	Kind    string `json:"kind"`
	Value   string `json:"value"`
	Account string `json:"account"`
	db.AssetDoc
}

func inventoryCmd(ctx context.Context, cfg config.Config, args []string) error {
	if len(args) >= 1 && args[0] == "scan" {
		return inventoryScan(ctx, cfg)
	}
	if len(args) != 2 || args[0] != "import" {
		return errors.New("usage: pahredar inventory import <file.json> | pahredar inventory scan")
	}
	raw, err := os.ReadFile(args[1])
	if err != nil {
		return err
	}
	var f invFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return fmt.Errorf("parse %s: %w", args[1], err)
	}
	store, closeStore, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer closeStore()
	dir := filepath.Dir(args[1])
	hc := &http.Client{Timeout: 60 * time.Second}
	const actor = "import"

	for _, c := range f.Clients {
		cid, err := store.EnsureClient(ctx, c.Slug, c.Name, c.Notes)
		if err != nil {
			return fmt.Errorf("client %s: %w", c.Slug, err)
		}
		if c.Profile != nil {
			p := *c.Profile
			p.Name, p.Notes = c.Name, c.Notes
			if p.Status == "" {
				p.Status = "onboarding"
			}
			if _, err := store.UpdateClientProfile(ctx, cid, p); err != nil {
				return fmt.Errorf("client %s profile: %w", c.Slug, err)
			}
		}
		accounts := map[string]int64{}
		for _, a := range c.Accounts {
			id, err := store.UpsertAccount(ctx, cid, a)
			if err != nil {
				return fmt.Errorf("%s account %s: %w", c.Slug, a.Name, err)
			}
			accounts[a.Name] = id
		}
		refs := map[string]int64{}
		created := 0
		for _, a := range c.Assets {
			if a.Account != "" {
				id, ok := accounts[a.Account]
				if !ok {
					return fmt.Errorf("%s asset %s: unknown account %q", c.Slug, a.Ref, a.Account)
				}
				a.AccountID = &id
			}
			id, isNew, err := store.UpsertInventoryAsset(ctx, cid, a.Kind, a.Value, a.AssetDoc, "import", actor)
			if err != nil {
				return fmt.Errorf("%s asset %s: %w", c.Slug, a.Ref, err)
			}
			if isNew {
				created++
			}
			refs[a.Ref] = id
		}
		for _, r := range c.Relations {
			from, ok1 := refs[r.From]
			to, ok2 := refs[r.To]
			if !ok1 || !ok2 {
				return fmt.Errorf("%s relation %s -%s-> %s: unknown ref", c.Slug, r.From, r.Kind, r.To)
			}
			if err := store.AddAssetRelation(ctx, from, to, r.Kind, r.Note, actor); err != nil {
				return err
			}
		}
		for _, step := range c.ConfirmSteps {
			if err := store.SetClientStep(ctx, cid, step, true, actor); err != nil {
				return err
			}
		}
		sboms := 0
		for _, b := range c.SBOMs {
			aid, ok := refs[b.Asset]
			if !ok {
				return fmt.Errorf("%s sbom: unknown asset ref %q", c.Slug, b.Asset)
			}
			if have, err := store.HasAssetSBOM(ctx, aid, b.Version); err != nil || have {
				if err != nil {
					return err
				}
				continue
			}
			body, err := os.ReadFile(filepath.Join(dir, b.File))
			if err != nil {
				return err
			}
			if _, err := sbom.Import(ctx, store, hc, body, &cid, &aid, b.Name, b.Version, b.Source); err != nil {
				return fmt.Errorf("%s sbom %s: %w", c.Slug, b.File, err)
			}
			sboms++
		}
		slog.Info("inventory imported", "client", c.Slug, "accounts", len(accounts), "assets", len(refs), "new", created, "relations", len(c.Relations), "sboms_added", sboms)
	}
	return nil
}

// inventoryScan queues a passive scan for every domain, URL and IP that has
// never been scanned; the server's scanner worker picks them up.
func inventoryScan(ctx context.Context, cfg config.Config) error {
	store, closeStore, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer closeStore()
	n, err := assets.RescanDue(ctx, store, jobs.New(store, slog.Default()), 100*365*24*time.Hour)
	if err != nil {
		return err
	}
	slog.Info("scans queued for never-scanned assets", "count", n)
	return nil
}
