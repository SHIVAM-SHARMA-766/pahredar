package db

import (
	"context"
	"encoding/json"
)

// ATT&CK knowledge-base entities beyond tactics/techniques.
type AttackGroup struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	URL         string   `json:"url,omitempty"`
	Aliases     []string `json:"aliases"`
	Techniques  []string `json:"techniques"`
	Software    []string `json:"software"`
}
type AttackSoftware struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Description string   `json:"description,omitempty"`
	URL         string   `json:"url,omitempty"`
	Aliases     []string `json:"aliases"`
	Platforms   []string `json:"platforms"`
	Techniques  []string `json:"techniques"`
	Groups      []string `json:"groups"`
}
type AttackMitigation struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	URL         string   `json:"url,omitempty"`
	Techniques  []string `json:"techniques"`
}
type AttackCampaign struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	URL         string   `json:"url,omitempty"`
	Aliases     []string `json:"aliases"`
	FirstSeen   string   `json:"first_seen,omitempty"`
	LastSeen    string   `json:"last_seen,omitempty"`
	Techniques  []string `json:"techniques"`
	Groups      []string `json:"groups"`
	Software    []string `json:"software"`
}
type AttackDataSource struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	URL         string   `json:"url,omitempty"`
	Platforms   []string `json:"platforms"`
}

// AttackKB is a full knowledge-base snapshot to replace in one transaction.
type AttackKB struct {
	Tactics     []AttackTactic
	Techniques  []AttackTechnique
	Groups      []AttackGroup
	Software    []AttackSoftware
	Mitigations []AttackMitigation
	Campaigns   []AttackCampaign
	DataSources []AttackDataSource
}

func arr(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ReplaceAttackKB makes all ATT&CK tables equal to the snapshot. Returns the
// tactic + technique counts (for the sync run record).
func (s *Store) ReplaceAttackKB(ctx context.Context, kb AttackKB) (int, int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `TRUNCATE attack_tactic, attack_technique, attack_group, attack_software, attack_mitigation, attack_campaign, attack_datasource`); err != nil {
		return 0, 0, err
	}
	for _, t := range kb.Tactics {
		if _, err := tx.Exec(ctx, `INSERT INTO attack_tactic (id,name,shortname,description,url,ord) VALUES ($1,$2,$3,$4,$5,$6)`,
			t.ID, t.Name, t.Shortname, t.Description, t.URL, t.Order); err != nil {
			return 0, 0, err
		}
	}
	for _, t := range kb.Techniques {
		mits := t.Mitigations
		if len(mits) == 0 {
			mits = json.RawMessage("[]")
		}
		if _, err := tx.Exec(ctx, `INSERT INTO attack_technique (id,name,description,tactics,is_sub,parent,url,detection,platforms,mitigations,groups,software,data_sources)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) ON CONFLICT (id) DO NOTHING`,
			t.ID, t.Name, t.Description, arr(t.Tactics), t.IsSub, t.Parent, t.URL, t.Detection, arr(t.Platforms), mits, arr(t.Groups), arr(t.Software), arr(t.DataSources)); err != nil {
			return 0, 0, err
		}
	}
	for _, g := range kb.Groups {
		if _, err := tx.Exec(ctx, `INSERT INTO attack_group (id,name,description,url,aliases,techniques,software) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (id) DO NOTHING`,
			g.ID, g.Name, g.Description, g.URL, arr(g.Aliases), arr(g.Techniques), arr(g.Software)); err != nil {
			return 0, 0, err
		}
	}
	for _, sw := range kb.Software {
		if _, err := tx.Exec(ctx, `INSERT INTO attack_software (id,name,type,description,url,aliases,platforms,techniques,groups) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (id) DO NOTHING`,
			sw.ID, sw.Name, sw.Type, sw.Description, sw.URL, arr(sw.Aliases), arr(sw.Platforms), arr(sw.Techniques), arr(sw.Groups)); err != nil {
			return 0, 0, err
		}
	}
	for _, m := range kb.Mitigations {
		if _, err := tx.Exec(ctx, `INSERT INTO attack_mitigation (id,name,description,url,techniques) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (id) DO NOTHING`,
			m.ID, m.Name, m.Description, m.URL, arr(m.Techniques)); err != nil {
			return 0, 0, err
		}
	}
	for _, c := range kb.Campaigns {
		if _, err := tx.Exec(ctx, `INSERT INTO attack_campaign (id,name,description,url,aliases,first_seen,last_seen,techniques,groups,software) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT (id) DO NOTHING`,
			c.ID, c.Name, c.Description, c.URL, arr(c.Aliases), c.FirstSeen, c.LastSeen, arr(c.Techniques), arr(c.Groups), arr(c.Software)); err != nil {
			return 0, 0, err
		}
	}
	for _, d := range kb.DataSources {
		if _, err := tx.Exec(ctx, `INSERT INTO attack_datasource (id,name,description,url,platforms) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (id) DO NOTHING`,
			d.ID, d.Name, d.Description, d.URL, arr(d.Platforms)); err != nil {
			return 0, 0, err
		}
	}
	return len(kb.Tactics), len(kb.Techniques), tx.Commit(ctx)
}

// --- list / get reads ---------------------------------------------------------

// AttackEntityRef is a lightweight {id,name} for list views.
type AttackEntityRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (s *Store) listRefs(ctx context.Context, q string, args ...any) ([]AttackEntityRef, error) {
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AttackEntityRef{}
	for rows.Next() {
		var r AttackEntityRef
		if err := rows.Scan(&r.ID, &r.Name); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ListAttackGroups(ctx context.Context) ([]AttackEntityRef, error) {
	return s.listRefs(ctx, `SELECT id, name FROM attack_group ORDER BY name`)
}
func (s *Store) ListAttackSoftware(ctx context.Context) ([]AttackEntityRef, error) {
	return s.listRefs(ctx, `SELECT id, name FROM attack_software ORDER BY name`)
}
func (s *Store) ListAttackMitigations(ctx context.Context) ([]AttackEntityRef, error) {
	return s.listRefs(ctx, `SELECT id, name FROM attack_mitigation ORDER BY id`)
}
func (s *Store) ListAttackCampaigns(ctx context.Context) ([]AttackEntityRef, error) {
	return s.listRefs(ctx, `SELECT id, name FROM attack_campaign ORDER BY name`)
}
func (s *Store) ListAttackDataSources(ctx context.Context) ([]AttackDataSource, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, description, url, platforms FROM attack_datasource ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AttackDataSource{}
	for rows.Next() {
		var d AttackDataSource
		if err := rows.Scan(&d.ID, &d.Name, &d.Description, &d.URL, &d.Platforms); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) GetAttackGroup(ctx context.Context, id string) (*AttackGroup, error) {
	var g AttackGroup
	err := s.pool.QueryRow(ctx, `SELECT id,name,description,url,aliases,techniques,software FROM attack_group WHERE id=$1`, id).
		Scan(&g.ID, &g.Name, &g.Description, &g.URL, &g.Aliases, &g.Techniques, &g.Software)
	if err != nil {
		return nil, err
	}
	return &g, nil
}
func (s *Store) GetAttackSoftware(ctx context.Context, id string) (*AttackSoftware, error) {
	var sw AttackSoftware
	err := s.pool.QueryRow(ctx, `SELECT id,name,type,description,url,aliases,platforms,techniques,groups FROM attack_software WHERE id=$1`, id).
		Scan(&sw.ID, &sw.Name, &sw.Type, &sw.Description, &sw.URL, &sw.Aliases, &sw.Platforms, &sw.Techniques, &sw.Groups)
	if err != nil {
		return nil, err
	}
	return &sw, nil
}
func (s *Store) GetAttackMitigation(ctx context.Context, id string) (*AttackMitigation, error) {
	var m AttackMitigation
	err := s.pool.QueryRow(ctx, `SELECT id,name,description,url,techniques FROM attack_mitigation WHERE id=$1`, id).
		Scan(&m.ID, &m.Name, &m.Description, &m.URL, &m.Techniques)
	if err != nil {
		return nil, err
	}
	return &m, nil
}
func (s *Store) GetAttackCampaign(ctx context.Context, id string) (*AttackCampaign, error) {
	var c AttackCampaign
	err := s.pool.QueryRow(ctx, `SELECT id,name,description,url,aliases,first_seen,last_seen,techniques,groups,software FROM attack_campaign WHERE id=$1`, id).
		Scan(&c.ID, &c.Name, &c.Description, &c.URL, &c.Aliases, &c.FirstSeen, &c.LastSeen, &c.Techniques, &c.Groups, &c.Software)
	if err != nil {
		return nil, err
	}
	return &c, nil
}
