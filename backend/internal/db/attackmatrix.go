package db

import (
	"context"
	"encoding/json"
)

// AttackTactic / AttackTechnique mirror the ingested ATT&CK matrix.
type AttackTactic struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Shortname   string `json:"shortname"`
	Description string `json:"description,omitempty"`
	URL         string `json:"url,omitempty"`
	Order       int    `json:"order"`
}

type AttackTechnique struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Tactics     []string        `json:"tactics"`
	IsSub       bool            `json:"is_sub"`
	Parent      string          `json:"parent,omitempty"`
	URL         string          `json:"url,omitempty"`
	Detection   string          `json:"detection,omitempty"`
	Platforms   []string        `json:"platforms,omitempty"`
	Mitigations json.RawMessage `json:"mitigations,omitempty"`
}

// ReplaceAttackMatrix makes the tactic/technique tables equal to the snapshot.
func (s *Store) ReplaceAttackMatrix(ctx context.Context, tactics []AttackTactic, techniques []AttackTechnique) (int, int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `TRUNCATE attack_tactic, attack_technique`); err != nil {
		return 0, 0, err
	}
	for _, t := range tactics {
		if _, err := tx.Exec(ctx, `INSERT INTO attack_tactic (id, name, shortname, description, url, ord)
			VALUES ($1,$2,$3,$4,$5,$6)`, t.ID, t.Name, t.Shortname, t.Description, t.URL, t.Order); err != nil {
			return 0, 0, err
		}
	}
	for _, t := range techniques {
		if t.Tactics == nil {
			t.Tactics = []string{}
		}
		if t.Platforms == nil {
			t.Platforms = []string{}
		}
		mits := t.Mitigations
		if len(mits) == 0 {
			mits = json.RawMessage("[]")
		}
		if _, err := tx.Exec(ctx, `INSERT INTO attack_technique (id, name, description, tactics, is_sub, parent, url, detection, platforms, mitigations)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT (id) DO NOTHING`,
			t.ID, t.Name, t.Description, t.Tactics, t.IsSub, t.Parent, t.URL, t.Detection, t.Platforms, mits); err != nil {
			return 0, 0, err
		}
	}
	return len(tactics), len(techniques), tx.Commit(ctx)
}

// AttackMatrix returns all tactics (ordered) and techniques for the matrix view.
func (s *Store) AttackMatrix(ctx context.Context) ([]AttackTactic, []AttackTechnique, error) {
	trows, err := s.pool.Query(ctx, `SELECT id, name, shortname, description, url, ord FROM attack_tactic ORDER BY ord, id`)
	if err != nil {
		return nil, nil, err
	}
	tactics := []AttackTactic{}
	for trows.Next() {
		var t AttackTactic
		if err := trows.Scan(&t.ID, &t.Name, &t.Shortname, &t.Description, &t.URL, &t.Order); err != nil {
			trows.Close()
			return nil, nil, err
		}
		tactics = append(tactics, t)
	}
	trows.Close()
	if err := trows.Err(); err != nil {
		return nil, nil, err
	}

	qrows, err := s.pool.Query(ctx, `SELECT id, name, description, tactics, is_sub, parent, url FROM attack_technique ORDER BY id`)
	if err != nil {
		return nil, nil, err
	}
	defer qrows.Close()
	techniques := []AttackTechnique{}
	for qrows.Next() {
		var t AttackTechnique
		if err := qrows.Scan(&t.ID, &t.Name, &t.Description, &t.Tactics, &t.IsSub, &t.Parent, &t.URL); err != nil {
			return nil, nil, err
		}
		techniques = append(techniques, t)
	}
	return tactics, techniques, qrows.Err()
}

// AttackTechniqueDetail is one technique plus the sub-techniques and tracked
// CVEs associated with it.
type AttackTechniqueDetail struct {
	Technique AttackTechnique   `json:"technique"`
	SubTechs  []AttackTechnique `json:"sub_techniques"`
	CVEs      []string          `json:"cves"`
}

// GetAttackTechnique returns a technique with its sub-techniques and the tracked
// CVEs mapped to it (via attack_mapping).
func (s *Store) GetAttackTechnique(ctx context.Context, id string) (*AttackTechniqueDetail, error) {
	var t AttackTechnique
	err := s.pool.QueryRow(ctx, `SELECT id, name, description, tactics, is_sub, parent, url, detection, platforms, mitigations FROM attack_technique WHERE id = $1`, id).
		Scan(&t.ID, &t.Name, &t.Description, &t.Tactics, &t.IsSub, &t.Parent, &t.URL, &t.Detection, &t.Platforms, &t.Mitigations)
	if err != nil {
		return nil, err
	}
	out := &AttackTechniqueDetail{Technique: t, SubTechs: []AttackTechnique{}, CVEs: []string{}}

	subs, err := s.pool.Query(ctx, `SELECT id, name, description, tactics, is_sub, parent, url FROM attack_technique WHERE parent = $1 ORDER BY id`, id)
	if err == nil {
		for subs.Next() {
			var st AttackTechnique
			if subs.Scan(&st.ID, &st.Name, &st.Description, &st.Tactics, &st.IsSub, &st.Parent, &st.URL) == nil {
				out.SubTechs = append(out.SubTechs, st)
			}
		}
		subs.Close()
	}

	// CVEs mapped to this technique (match the technique and, for a base
	// technique, its sub-techniques' "T1059.x" ids too).
	cves, err := s.pool.Query(ctx, `
		SELECT DISTINCT cve_id FROM attack_mapping
		WHERE technique_id = $1 OR technique_id LIKE $1 || '.%'
		ORDER BY cve_id DESC LIMIT 200`, id)
	if err == nil {
		for cves.Next() {
			var c string
			if cves.Scan(&c) == nil {
				out.CVEs = append(out.CVEs, c)
			}
		}
		cves.Close()
	}
	return out, nil
}
