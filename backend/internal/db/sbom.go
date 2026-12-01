package db

import (
	"context"
	"time"
)

// SBOMComponentIn is a component to store with its resolved OSV vulnerabilities.
type SBOMComponentIn struct {
	Name      string
	Version   string
	Ecosystem string
	Purl      string
	VulnIDs   []string
}

// SBOMSummary is one stored SBOM in the list view.
type SBOMSummary struct {
	ID              int64   `json:"id"`
	Name            string  `json:"name"`
	ClientID        *int64  `json:"client_id,omitempty"`
	ClientName      *string `json:"client_name,omitempty"`
	CreatedAt       string  `json:"created_at"`
	ComponentCount  int     `json:"component_count"`
	VulnerableCount int     `json:"vulnerable_count"`
	VulnCount       int     `json:"vuln_count"`
	AssetID         *int64  `json:"asset_id,omitempty"`
	AssetLabel      *string `json:"asset_label,omitempty"`
	Version         string  `json:"version"`
	Source          string  `json:"source"`
}

// SBOMComponent is a component in the detail view.
type SBOMComponent struct {
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Ecosystem string   `json:"ecosystem,omitempty"`
	Purl      string   `json:"purl,omitempty"`
	VulnIDs   []string `json:"vuln_ids"`
}

// SBOMDetail is one SBOM with its components.
type SBOMDetail struct {
	SBOMSummary
	Components []SBOMComponent `json:"components"`
}

// CreateSBOM stores an SBOM and its components in one transaction, computing the
// component / vulnerable-component / total-vuln counts.
func (s *Store) CreateSBOM(ctx context.Context, clientID *int64, name, format string, comps []SBOMComponentIn) (int64, error) {
	return s.CreateAssetSBOM(ctx, clientID, nil, name, format, "", "", comps)
}

// CreateAssetSBOM stores an SBOM attached to the asset it describes, with a
// version label (a release, a commit) and where it came from (the tool).
func (s *Store) CreateAssetSBOM(ctx context.Context, clientID, assetID *int64, name, format, version, source string, comps []SBOMComponentIn) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	vulnerable, vulns := 0, 0
	for _, c := range comps {
		if len(c.VulnIDs) > 0 {
			vulnerable++
			vulns += len(c.VulnIDs)
		}
	}
	var id int64
	err = tx.QueryRow(ctx, `
		INSERT INTO sbom (client_id, asset_id, name, format, version, source, component_count, vulnerable_count, vuln_count)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
		clientID, assetID, name, format, version, source, len(comps), vulnerable, vulns).Scan(&id)
	if err != nil {
		return 0, err
	}
	for _, c := range comps {
		vids := c.VulnIDs
		if vids == nil {
			vids = []string{}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO sbom_component (sbom_id, name, version, ecosystem, purl, vuln_ids)
			VALUES ($1, $2, $3, $4, $5, $6)`,
			id, c.Name, c.Version, c.Ecosystem, c.Purl, vids); err != nil {
			return 0, err
		}
	}
	return id, tx.Commit(ctx)
}

// ListSBOMs returns stored SBOMs, newest first.
func (s *Store) ListSBOMs(ctx context.Context) ([]SBOMSummary, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT b.id, b.name, b.client_id, c.name, b.created_at, b.component_count, b.vulnerable_count, b.vuln_count,
		       b.asset_id, nullif(coalesce(nullif(a.label, ''), a.value), ''), b.version, b.source
		FROM sbom b LEFT JOIN client c ON c.id = b.client_id LEFT JOIN asset a ON a.id = b.asset_id
		ORDER BY b.created_at DESC, b.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SBOMSummary{}
	for rows.Next() {
		var b SBOMSummary
		var created time.Time
		if err := rows.Scan(&b.ID, &b.Name, &b.ClientID, &b.ClientName, &created, &b.ComponentCount, &b.VulnerableCount, &b.VulnCount, &b.AssetID, &b.AssetLabel, &b.Version, &b.Source); err != nil {
			return nil, err
		}
		b.CreatedAt = created.UTC().Format(time.RFC3339)
		out = append(out, b)
	}
	return out, rows.Err()
}

// GetSBOM returns one SBOM with its components (vulnerable ones first).
func (s *Store) GetSBOM(ctx context.Context, id int64) (*SBOMDetail, error) {
	var d SBOMDetail
	var created time.Time
	err := s.pool.QueryRow(ctx, `
		SELECT b.id, b.name, b.client_id, c.name, b.created_at, b.component_count, b.vulnerable_count, b.vuln_count,
		       b.asset_id, nullif(coalesce(nullif(a.label, ''), a.value), ''), b.version, b.source
		FROM sbom b LEFT JOIN client c ON c.id = b.client_id LEFT JOIN asset a ON a.id = b.asset_id
		WHERE b.id = $1`, id).
		Scan(&d.ID, &d.Name, &d.ClientID, &d.ClientName, &created, &d.ComponentCount, &d.VulnerableCount, &d.VulnCount, &d.AssetID, &d.AssetLabel, &d.Version, &d.Source)
	if err != nil {
		return nil, err
	}
	d.CreatedAt = created.UTC().Format(time.RFC3339)
	rows, err := s.pool.Query(ctx, `
		SELECT name, version, ecosystem, purl, vuln_ids
		FROM sbom_component WHERE sbom_id = $1
		ORDER BY (array_length(vuln_ids, 1) IS NULL), name`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	d.Components = []SBOMComponent{}
	for rows.Next() {
		var c SBOMComponent
		if err := rows.Scan(&c.Name, &c.Version, &c.Ecosystem, &c.Purl, &c.VulnIDs); err != nil {
			return nil, err
		}
		d.Components = append(d.Components, c)
	}
	return &d, rows.Err()
}

// DeleteSBOM removes an SBOM and its components.
func (s *Store) DeleteSBOM(ctx context.Context, id int64) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM sbom WHERE id = $1`, id)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
