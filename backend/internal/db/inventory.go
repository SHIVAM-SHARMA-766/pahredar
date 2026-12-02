package db

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Inventory: accounts, the document fields of an asset, relations between
// assets and the change history. See migration 00061.

// Account is a cloud account, an on-prem site or a SaaS (a DNS host) that a
// client's assets live in.
type Account struct {
	ID          int64           `json:"id"`
	ClientID    int64           `json:"client_id"`
	Name        string          `json:"name"`
	Kind        string          `json:"kind"`
	Provider    string          `json:"provider"`
	ExternalID  string          `json:"external_id"`
	Region      string          `json:"region"`
	Description string          `json:"description"`
	Attrs       json.RawMessage `json:"attrs"`
	CreatedAt   time.Time       `json:"created_at"`
	AssetCount  int             `json:"asset_count"`
}

const accountCols = `id, client_id, name, kind, provider, external_id, region, description, attrs, created_at,
	(SELECT count(*) FROM asset WHERE account_id = account.id)`

func scanAccount(row pgx.Row) (Account, error) {
	var a Account
	err := row.Scan(&a.ID, &a.ClientID, &a.Name, &a.Kind, &a.Provider, &a.ExternalID, &a.Region, &a.Description, &a.Attrs, &a.CreatedAt, &a.AssetCount)
	return a, err
}

// ListAccounts returns accounts of the given clients (all when allClients).
func (s *Store) ListAccounts(ctx context.Context, allClients bool, clientIDs []int64) ([]Account, error) {
	q := `SELECT ` + accountCols + ` FROM account`
	args := []any{}
	if !allClients {
		if len(clientIDs) == 0 {
			return []Account{}, nil
		}
		q += ` WHERE client_id = ANY($1)`
		args = append(args, clientIDs)
	}
	rows, err := s.pool.Query(ctx, q+` ORDER BY client_id, kind, name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Account{}
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) GetAccount(ctx context.Context, id int64) (*Account, error) {
	a, err := scanAccount(s.pool.QueryRow(ctx, `SELECT `+accountCols+` FROM account WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &a, err
}

// AccountIn is what creates or updates an account.
type AccountIn struct {
	Name        string          `json:"name"`
	Kind        string          `json:"kind"`
	Provider    string          `json:"provider"`
	ExternalID  string          `json:"external_id"`
	Region      string          `json:"region"`
	Description string          `json:"description"`
	Attrs       json.RawMessage `json:"attrs"`
}

func orEmptyObject(r json.RawMessage) json.RawMessage {
	if len(bytes.TrimSpace(r)) == 0 || string(bytes.TrimSpace(r)) == "null" {
		return json.RawMessage(`{}`)
	}
	return r
}

// UpsertAccount creates an account or updates the one with the same name.
func (s *Store) UpsertAccount(ctx context.Context, clientID int64, in AccountIn) (int64, error) {
	if in.Kind == "" {
		in.Kind = "cloud"
	}
	var id int64
	err := s.pool.QueryRow(ctx, `
		INSERT INTO account (client_id, name, kind, provider, external_id, region, description, attrs)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (client_id, name) DO UPDATE SET kind = EXCLUDED.kind, provider = EXCLUDED.provider,
			external_id = EXCLUDED.external_id, region = EXCLUDED.region, description = EXCLUDED.description, attrs = EXCLUDED.attrs
		RETURNING id`, clientID, in.Name, in.Kind, in.Provider, in.ExternalID, in.Region, in.Description, orEmptyObject(in.Attrs)).Scan(&id)
	return id, err
}

func (s *Store) UpdateAccount(ctx context.Context, id int64, in AccountIn) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE account SET name = $2, kind = $3, provider = $4, external_id = $5, region = $6, description = $7, attrs = $8
		WHERE id = $1`, id, in.Name, in.Kind, in.Provider, in.ExternalID, in.Region, in.Description, orEmptyObject(in.Attrs))
	return err
}

func (s *Store) DeleteAccount(ctx context.Context, id int64) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM account WHERE id = $1`, id)
	return err
}

// AssetDoc is the editable document part of an asset.
type AssetDoc struct {
	AccountID   *int64          `json:"account_id"`
	Label       string          `json:"label"`
	Description string          `json:"description"`
	Environment string          `json:"environment"`
	Owner       string          `json:"owner"`
	Criticality string          `json:"criticality"`
	Status      string          `json:"status"`
	Tags        []string        `json:"tags"`
	Attrs       json.RawMessage `json:"attrs"`
	Notes       string          `json:"notes"`
}

func docOf(a *Asset) AssetDoc {
	return AssetDoc{AccountID: a.AccountID, Label: a.Label, Description: a.Description, Environment: a.Environment, Owner: a.Owner,
		Criticality: a.Criticality, Status: a.Status, Tags: a.Tags, Attrs: a.Attrs, Notes: a.Notes}
}

// diffDoc lists the fields that differ between two documents as
// (field, old, new) text, for the change history.
func diffDoc(old, nw AssetDoc) [][3]string {
	str := func(p *int64) string {
		if p == nil {
			return ""
		}
		return fmt.Sprint(*p)
	}
	js := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	normAttrs := func(r json.RawMessage) string {
		var v any
		if json.Unmarshal(orEmptyObject(r), &v) != nil {
			return string(r)
		}
		return js(v)
	}
	pairs := [][3]string{
		{"account", str(old.AccountID), str(nw.AccountID)},
		{"label", old.Label, nw.Label},
		{"description", old.Description, nw.Description},
		{"environment", old.Environment, nw.Environment},
		{"owner", old.Owner, nw.Owner},
		{"criticality", old.Criticality, nw.Criticality},
		{"status", old.Status, nw.Status},
		{"tags", js(old.Tags), js(nw.Tags)},
		{"attributes", normAttrs(old.Attrs), normAttrs(nw.Attrs)},
		{"notes", old.Notes, nw.Notes},
	}
	out := [][3]string{}
	for _, p := range pairs {
		if p[1] != p[2] {
			out = append(out, p)
		}
	}
	return out
}

// UpdateAssetDoc writes an asset's document fields and records each changed
// field in asset_change under actor. It returns the number of changes.
func (s *Store) UpdateAssetDoc(ctx context.Context, id int64, doc AssetDoc, actor string) (int, error) {
	cur, err := s.GetAsset(ctx, id)
	if err != nil {
		return 0, err
	}
	if doc.Tags == nil {
		doc.Tags = []string{}
	}
	if doc.Status == "" {
		doc.Status = "active"
	}
	doc.Attrs = orEmptyObject(doc.Attrs)
	changes := diffDoc(docOf(cur), doc)
	if len(changes) == 0 {
		return 0, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `
		UPDATE asset SET account_id = $2, label = $3, description = $4, environment = $5, owner = $6, criticality = $7,
			status = $8, tags = $9, attrs = $10, notes = $11, updated_at = now()
		WHERE id = $1`, id, doc.AccountID, doc.Label, doc.Description, doc.Environment, doc.Owner, doc.Criticality,
		doc.Status, doc.Tags, doc.Attrs, doc.Notes); err != nil {
		return 0, err
	}
	for _, c := range changes {
		if _, err := tx.Exec(ctx, `INSERT INTO asset_change (asset_id, actor, field, old, new) VALUES ($1, $2, $3, $4, $5)`,
			id, actor, c[0], c[1], c[2]); err != nil {
			return 0, err
		}
	}
	return len(changes), tx.Commit(ctx)
}

// UpsertInventoryAsset creates an asset (client+kind+value) with its
// document, or updates the existing one recording what changed. source is
// how it got here (import, discovered). It marks the asset verified now.
func (s *Store) UpsertInventoryAsset(ctx context.Context, clientID int64, kind, value string, doc AssetDoc, source, actor string) (int64, bool, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `SELECT id FROM asset WHERE client_id = $1 AND kind = $2 AND value = $3`, clientID, kind, value).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		if doc.Tags == nil {
			doc.Tags = []string{}
		}
		if doc.Status == "" {
			doc.Status = "active"
		}
		err = s.pool.QueryRow(ctx, `
			INSERT INTO asset (client_id, kind, value, account_id, label, description, environment, owner, criticality, status, tags, attrs, notes, source, verified_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, now()) RETURNING id`,
			clientID, kind, value, doc.AccountID, doc.Label, doc.Description, doc.Environment, doc.Owner, doc.Criticality,
			doc.Status, doc.Tags, orEmptyObject(doc.Attrs), doc.Notes, source).Scan(&id)
		if err != nil {
			return 0, false, err
		}
		_, err = s.pool.Exec(ctx, `INSERT INTO asset_change (asset_id, actor, field, new) VALUES ($1, $2, 'created', $3)`, id, actor, source)
		return id, true, err
	}
	if err != nil {
		return 0, false, err
	}
	if _, err := s.UpdateAssetDoc(ctx, id, doc, actor); err != nil {
		return 0, false, err
	}
	_, err = s.pool.Exec(ctx, `UPDATE asset SET verified_at = now() WHERE id = $1`, id)
	return id, false, err
}

// MarkAssetVerified records that someone confirmed the asset is as described.
func (s *Store) MarkAssetVerified(ctx context.Context, id int64, actor string) error {
	if _, err := s.pool.Exec(ctx, `UPDATE asset SET verified_at = now() WHERE id = $1`, id); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO asset_change (asset_id, actor, field, new) VALUES ($1, $2, 'verified', '')`, id, actor)
	return err
}

// AssetChange is one entry in an asset's history.
type AssetChange struct {
	At    time.Time `json:"at"`
	Actor string    `json:"actor"`
	Field string    `json:"field"`
	Old   string    `json:"old"`
	New   string    `json:"new"`
}

func (s *Store) AssetChanges(ctx context.Context, id int64, limit int) ([]AssetChange, error) {
	rows, err := s.pool.Query(ctx, `SELECT at, actor, field, old, new FROM asset_change WHERE asset_id = $1 ORDER BY at DESC, id DESC LIMIT $2`, id, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssetChange{}
	for rows.Next() {
		var c AssetChange
		if err := rows.Scan(&c.At, &c.Actor, &c.Field, &c.Old, &c.New); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AssetLink is a relation seen from one asset: the other end and the
// direction ("out": this asset <kind> other; "in": other <kind> this asset).
type AssetLink struct {
	Kind      string `json:"kind"`
	Direction string `json:"direction"`
	Note      string `json:"note"`
	OtherID   int64  `json:"other_id"`
	OtherKind string `json:"other_kind"`
	Value     string `json:"value"`
	Label     string `json:"label"`
	Status    string `json:"status"`
	ClientID  *int64 `json:"client_id,omitempty"`
}

func (s *Store) AssetLinks(ctx context.Context, id int64) ([]AssetLink, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT r.kind, 'out', r.note, a.id, a.kind, a.value, a.label, a.status, a.client_id FROM asset_relation r JOIN asset a ON a.id = r.to_id WHERE r.from_id = $1
		UNION ALL
		SELECT r.kind, 'in', r.note, a.id, a.kind, a.value, a.label, a.status, a.client_id FROM asset_relation r JOIN asset a ON a.id = r.from_id WHERE r.to_id = $1
		ORDER BY 1, 2, 6`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssetLink{}
	for rows.Next() {
		var l AssetLink
		if err := rows.Scan(&l.Kind, &l.Direction, &l.Note, &l.OtherID, &l.OtherKind, &l.Value, &l.Label, &l.Status, &l.ClientID); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// Relation is one stored link, for the inventory map.
type Relation struct {
	FromID int64  `json:"from_id"`
	ToID   int64  `json:"to_id"`
	Kind   string `json:"kind"`
}

// ClientRelations returns every relation whose source asset is visible.
func (s *Store) ClientRelations(ctx context.Context, allClients bool, clientIDs []int64) ([]Relation, error) {
	q := `SELECT r.from_id, r.to_id, r.kind FROM asset_relation r JOIN asset a ON a.id = r.from_id`
	args := []any{}
	if !allClients {
		if len(clientIDs) == 0 {
			return []Relation{}, nil
		}
		q += ` WHERE a.client_id = ANY($1)`
		args = append(args, clientIDs)
	}
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Relation{}
	for rows.Next() {
		var r Relation
		if err := rows.Scan(&r.FromID, &r.ToID, &r.Kind); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) AddAssetRelation(ctx context.Context, from, to int64, kind, note, actor string) error {
	tag, err := s.pool.Exec(ctx, `INSERT INTO asset_relation (from_id, to_id, kind, note) VALUES ($1, $2, $3, $4)
		ON CONFLICT (from_id, to_id, kind) DO UPDATE SET note = EXCLUDED.note`, from, to, kind, note)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO asset_change (asset_id, actor, field, new) VALUES ($1, $2, 'link', $3)`, from, actor, fmt.Sprintf("%s #%d", kind, to))
	return err
}

func (s *Store) DeleteAssetRelation(ctx context.Context, from, to int64, kind, actor string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM asset_relation WHERE from_id = $1 AND to_id = $2 AND kind = $3`, from, to, kind)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO asset_change (asset_id, actor, field, old) VALUES ($1, $2, 'link', $3)`, from, actor, fmt.Sprintf("%s #%d", kind, to))
	return err
}

// AssetSBOMs lists the SBOMs that describe an asset, newest first.
func (s *Store) AssetSBOMs(ctx context.Context, id int64) ([]SBOMSummary, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, client_id, created_at, component_count, vulnerable_count, vuln_count, version, source
		FROM sbom WHERE asset_id = $1 ORDER BY created_at DESC, id DESC`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SBOMSummary{}
	for rows.Next() {
		var b SBOMSummary
		var created time.Time
		if err := rows.Scan(&b.ID, &b.Name, &b.ClientID, &created, &b.ComponentCount, &b.VulnerableCount, &b.VulnCount, &b.Version, &b.Source); err != nil {
			return nil, err
		}
		b.CreatedAt = created.UTC().Format(time.RFC3339)
		aid := id
		b.AssetID = &aid
		out = append(out, b)
	}
	return out, rows.Err()
}

// EnsureClient returns the client with slug, creating it (or updating its
// name and notes) as needed.
func (s *Store) EnsureClient(ctx context.Context, slug, name, notes string) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `
		INSERT INTO client (name, slug, notes) VALUES ($1, $2, $3)
		ON CONFLICT ((lower(slug))) DO UPDATE SET name = EXCLUDED.name, notes = EXCLUDED.notes
		RETURNING id`, name, slug, notes).Scan(&id)
	return id, err
}

// HasAssetSBOM reports whether an SBOM with this version is already stored
// for the asset (so a re-import does not duplicate it).
func (s *Store) HasAssetSBOM(ctx context.Context, assetID int64, version string) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sbom WHERE asset_id = $1 AND version = $2)`, assetID, version).Scan(&ok)
	return ok, err
}

// OCIComputeTargets returns the active compute assets that record an OCI
// instance (identifier ocid1.instance…) of clients that are not paused or
// offboarded — what the OCI collector refreshes.
func (s *Store) OCIComputeTargets(ctx context.Context) ([]Asset, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+assetCols+`
		FROM asset a LEFT JOIN scan sc ON sc.id = a.last_scan_id
		WHERE a.kind = 'compute' AND a.value LIKE 'ocid1.instance.%' AND a.status = 'active'
		  AND NOT EXISTS (SELECT 1 FROM client c WHERE c.id = a.client_id AND c.status IN ('paused', 'offboarded'))
		ORDER BY a.value, a.id`)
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

// TouchAssetVerified sets verified_at without a history entry (an automatic
// collector confirming the record on every run would flood the history).
func (s *Store) TouchAssetVerified(ctx context.Context, id int64) error {
	_, err := s.pool.Exec(ctx, `UPDATE asset SET verified_at = now() WHERE id = $1`, id)
	return err
}
