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
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/jobs"
)

// inventory import <file.json> loads clients from an inventory document
// (see assets.InvFile); SBOM file paths are relative to the document.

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
	var f assets.InvFile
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
	read := func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, name)) }
	for _, c := range f.Clients {
		res, err := assets.ImportClient(ctx, store, hc, c, "import", read)
		if err != nil {
			return fmt.Errorf("client %s: %w", c.Slug, err)
		}
		slog.Info("inventory imported", "client", c.Slug, "accounts", res.Accounts, "assets", res.Assets, "new", res.New, "relations", res.Relations, "sboms_added", res.SBOMs)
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
