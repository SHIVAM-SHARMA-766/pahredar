package db

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Asset is one tracked target (domain, URL, IP, product, or repo).
type Asset struct {
	ID            int64      `json:"id"`
	ClientID      *int64     `json:"client_id,omitempty"`
	Kind          string     `json:"kind"`
	Value         string     `json:"value"`
	Label         string     `json:"label"`
	Tags          []string   `json:"tags"`
	LastScanID    *int64     `json:"last_scan_id,omitempty"`
	LastScannedAt *time.Time `json:"last_scanned_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	// LastGrade/LastScore are joined from the latest scan when available.
	LastGrade string `json:"last_grade,omitempty"`
	LastScore *int   `json:"last_score,omitempty"`
	// CVECount/KEVCount summarise the CVEs matched to the asset.
	CVECount int `json:"cve_count"`
	KEVCount int `json:"kev_count"`

	// Inventory fields (migration 00061): where it lives, who owns it,
	// what state it is in, and anything type-specific in Attrs.
	AccountID   *int64          `json:"account_id,omitempty"`
	Description string          `json:"description"`
	Environment string          `json:"environment"`
	Owner       string          `json:"owner"`
	Criticality string          `json:"criticality"`
	Status      string          `json:"status"`
	Attrs       json.RawMessage `json:"attrs"`
	Notes       string          `json:"notes"`
	Source      string          `json:"source"`
	VerifiedAt  *time.Time      `json:"verified_at,omitempty"`
	UpdatedAt   time.Time       `json:"updated_at"`
	SBOMCount   int             `json:"sbom_count"`
	LinkCount   int             `json:"link_count"`
}

// assetCols is the full asset row (alias a, latest scan sc) in scanAsset order.
const assetCols = `a.id, a.client_id, a.kind, a.value, a.label, a.tags, a.last_scan_id, a.last_scanned_at, a.created_at,
	sc.grade, sc.score,
	(SELECT count(*) FROM asset_cve WHERE asset_id = a.id),
	(SELECT count(*) FROM asset_cve WHERE asset_id = a.id AND kev),
	a.account_id, a.description, a.environment, a.owner, a.criticality, a.status, a.attrs, a.notes, a.source, a.verified_at, a.updated_at,
	(SELECT count(*) FROM sbom WHERE asset_id = a.id),
	(SELECT count(*) FROM asset_relation WHERE from_id = a.id OR to_id = a.id)`

func scanAsset(row pgx.Row) (Asset, error) {
	var a Asset
	var grade *string
	err := row.Scan(&a.ID, &a.ClientID, &a.Kind, &a.Value, &a.Label, &a.Tags, &a.LastScanID, &a.LastScannedAt, &a.CreatedAt,
		&grade, &a.LastScore, &a.CVECount, &a.KEVCount,
		&a.AccountID, &a.Description, &a.Environment, &a.Owner, &a.Criticality, &a.Status, &a.Attrs, &a.Notes, &a.Source, &a.VerifiedAt, &a.UpdatedAt,
		&a.SBOMCount, &a.LinkCount)
	if grade != nil {
		a.LastGrade = *grade
	}
	return a, err
}

// CreateAsset inserts an asset for a client (idempotent on client+kind+value:
// returns the existing one's id if it already exists).
func (s *Store) CreateAsset(ctx context.Context, clientID int64, kind, value, label string, tags []string) (int64, error) {
	if tags == nil {
		tags = []string{}
	}
	var id int64
	err := s.pool.QueryRow(ctx, `
		INSERT INTO asset (client_id, kind, value, label, tags) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (client_id, kind, value) DO UPDATE SET label = EXCLUDED.label, tags = EXCLUDED.tags
		RETURNING id`, clientID, kind, value, label, tags).Scan(&id)
	return id, err
}

// ListAssets returns assets newest first, with the latest scan's grade, scoped
// to the caller's clients. When allClients is true (admin) every asset is
// returned; otherwise only assets whose client_id is in clientIDs.
func (s *Store) ListAssets(ctx context.Context, allClients bool, clientIDs []int64) ([]Asset, error) {
	where := ""
	args := []any{}
	if !allClients {
		if len(clientIDs) == 0 {
			return []Asset{}, nil // no client access → nothing to show
		}
		where = "WHERE a.client_id = ANY($1)"
		args = append(args, clientIDs)
	}
	rows, err := s.pool.Query(ctx, `SELECT `+assetCols+`
		FROM asset a LEFT JOIN scan sc ON sc.id = a.last_scan_id
		`+where+`
		ORDER BY a.kind, a.value`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Asset{}
	for rows.Next() {
		a, err := scanAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetAsset returns one asset by id.
func (s *Store) GetAsset(ctx context.Context, id int64) (*Asset, error) {
	a, err := scanAsset(s.pool.QueryRow(ctx, `SELECT `+assetCols+`
		FROM asset a LEFT JOIN scan sc ON sc.id = a.last_scan_id WHERE a.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// DeleteAsset removes an asset.
func (s *Store) DeleteAsset(ctx context.Context, id int64) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM asset WHERE id = $1`, id)
	return err
}

// LinkAssetScan records scanID as asset assetID's latest scan and tags the
// scan row with the asset, so the asset's scan history can be queried.
func (s *Store) LinkAssetScan(ctx context.Context, assetID, scanID int64) error {
	if _, err := s.pool.Exec(ctx, `UPDATE scan SET asset_id = $1 WHERE id = $2`, assetID, scanID); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx,
		`UPDATE asset SET last_scan_id = $2, last_scanned_at = now() WHERE id = $1`, assetID, scanID)
	return err
}

// AssetScans returns an asset's scan history, newest first.
func (s *Store) AssetScans(ctx context.Context, assetID int64, limit int) ([]ScanSummary, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, target, host, grade, score, created_at FROM scan WHERE asset_id = $1 ORDER BY created_at DESC LIMIT $2`,
		assetID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanSummary{}
	for rows.Next() {
		var x ScanSummary
		if err := rows.Scan(&x.ID, &x.Target, &x.Host, &x.Grade, &x.Score, &x.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// AssetCVE is a CVE matched to an asset.
type AssetCVE struct {
	CVEID     string    `json:"cve_id"`
	Product   string    `json:"product"`
	KEV       bool      `json:"kev"`
	FirstSeen time.Time `json:"first_seen"`
}

// ReplaceAssetCVEs sets the asset's matched CVEs to the given set (keeping
// first_seen for ones already present), and removes ones no longer matched.
func (s *Store) ReplaceAssetCVEs(ctx context.Context, assetID int64, cves []AssetCVE) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	ids := make([]string, len(cves))
	for i, c := range cves {
		ids[i] = c.CVEID
	}
	// Remove ones no longer matched.
	if _, err := tx.Exec(ctx, `DELETE FROM asset_cve WHERE asset_id = $1 AND NOT (cve_id = ANY($2))`, assetID, ids); err != nil {
		return err
	}
	for _, c := range cves {
		if _, err := tx.Exec(ctx, `
			INSERT INTO asset_cve (asset_id, cve_id, product, kev) VALUES ($1, $2, $3, $4)
			ON CONFLICT (asset_id, cve_id) DO UPDATE SET product = EXCLUDED.product, kev = EXCLUDED.kev`,
			assetID, c.CVEID, c.Product, c.KEV); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// AssetCVEs returns the CVEs matched to an asset, KEV first.
func (s *Store) AssetCVEs(ctx context.Context, assetID int64) ([]AssetCVE, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT cve_id, product, kev, first_seen FROM asset_cve WHERE asset_id = $1 ORDER BY kev DESC, cve_id`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssetCVE{}
	for rows.Next() {
		var c AssetCVE
		if err := rows.Scan(&c.CVEID, &c.Product, &c.KEV, &c.FirstSeen); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AssetsForCVE returns the assets matched to a CVE (the reverse lookup that
// alerting uses).
func (s *Store) AssetsForCVE(ctx context.Context, cveID string) ([]Asset, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT a.id, a.kind, a.value, a.label, a.tags, a.last_scan_id, a.last_scanned_at, a.created_at
		FROM asset a JOIN asset_cve ac ON ac.asset_id = a.id
		WHERE ac.cve_id = $1 ORDER BY a.value`, cveID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Asset{}
	for rows.Next() {
		var a Asset
		if err := rows.Scan(&a.ID, &a.Kind, &a.Value, &a.Label, &a.Tags, &a.LastScanID, &a.LastScannedAt, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AssetsDueForRescan returns scannable assets not scanned since before (or never).
func (s *Store) AssetsDueForRescan(ctx context.Context, before time.Time) ([]Asset, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, kind, value, label, tags, last_scan_id, last_scanned_at, created_at
		FROM asset
		WHERE kind IN ('domain','url','ip') AND (last_scanned_at IS NULL OR last_scanned_at < $1)
		  AND status = 'active' -- retired/planned assets and paused or offboarded clients are not scanned
		  AND NOT EXISTS (SELECT 1 FROM client c WHERE c.id = asset.client_id AND c.status IN ('paused', 'offboarded'))
		ORDER BY last_scanned_at NULLS FIRST`, before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Asset{}
	for rows.Next() {
		var a Asset
		if err := rows.Scan(&a.ID, &a.Kind, &a.Value, &a.Label, &a.Tags, &a.LastScanID, &a.LastScannedAt, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AssetTech is a product fingerprinted on an asset.
type AssetTech struct {
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	Version string `json:"version"`
}

// ReplaceAssetTech sets the asset's fingerprinted products to the given set.
func (s *Store) ReplaceAssetTech(ctx context.Context, assetID int64, techs []AssetTech) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM asset_tech WHERE asset_id = $1`, assetID); err != nil {
		return err
	}
	for _, t := range techs {
		if t.Vendor == "" || t.Product == "" {
			continue
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO asset_tech (asset_id, vendor, product, version) VALUES ($1, $2, $3, $4)
			 ON CONFLICT (asset_id, vendor, product) DO UPDATE SET version = EXCLUDED.version`,
			assetID, t.Vendor, t.Product, t.Version); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
