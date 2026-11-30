package db

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// AttackDomainTechnique is a technique in a non-Enterprise ATT&CK matrix (ICS or
// Mobile). Lighter than the Enterprise AttackTechnique — no group/software/CVE
// cross-links, which do not apply to these domains here.
type AttackDomainTechnique struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Tactics     []string `json:"tactics"`
	IsSub       bool     `json:"is_sub"`
	Parent      string   `json:"parent,omitempty"`
	URL         string   `json:"url,omitempty"`
	Platforms   []string `json:"platforms,omitempty"`
}

// DomainTacticRow / DomainTechniqueRow are the ingestion shapes.
type DomainTacticRow struct {
	ID        string
	Name      string
	Shortname string
	Order     int
}

type DomainTechniqueRow struct {
	ID          string
	Name        string
	Description string
	Tactics     []string
	IsSub       bool
	Parent      string
	URL         string
	Platforms   []string
}

// emptyIfNil keeps a NOT NULL text[] column happy under COPY (nil would encode
// as NULL).
func emptyIfNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// ReplaceDomainMatrix makes one domain's tactics and techniques equal to the
// given rows, in a single transaction (delete that domain, re-insert).
func (s *Store) ReplaceDomainMatrix(ctx context.Context, domain string, tactics []DomainTacticRow, techs []DomainTechniqueRow) error {
	if len(tactics) == 0 || len(techs) == 0 {
		return fmt.Errorf("refusing to replace attack domain %q: %d tactics, %d techniques", domain, len(tactics), len(techs))
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `DELETE FROM attack_domain_tactic WHERE domain = $1`, domain); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM attack_domain_technique WHERE domain = $1`, domain); err != nil {
		return err
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"attack_domain_tactic"},
		[]string{"domain", "id", "name", "shortname", "ord"},
		pgx.CopyFromSlice(len(tactics), func(i int) ([]any, error) {
			t := tactics[i]
			return []any{domain, t.ID, t.Name, t.Shortname, t.Order}, nil
		})); err != nil {
		return fmt.Errorf("copy domain tactics: %w", err)
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"attack_domain_technique"},
		[]string{"domain", "id", "name", "description", "tactics", "is_sub", "parent", "url", "platforms"},
		pgx.CopyFromSlice(len(techs), func(i int) ([]any, error) {
			t := techs[i]
			return []any{domain, t.ID, t.Name, t.Description, emptyIfNil(t.Tactics), t.IsSub, t.Parent, t.URL, emptyIfNil(t.Platforms)}, nil
		})); err != nil {
		return fmt.Errorf("copy domain techniques: %w", err)
	}
	return tx.Commit(ctx)
}

// DomainMatrix returns one domain's tactics (ordered) and techniques.
func (s *Store) DomainMatrix(ctx context.Context, domain string) ([]AttackTactic, []AttackDomainTechnique, error) {
	trows, err := s.pool.Query(ctx, `SELECT id, name, shortname, ''::text, ''::text, ord FROM attack_domain_tactic WHERE domain = $1 ORDER BY ord, id`, domain)
	if err != nil {
		return nil, nil, err
	}
	tactics, err := pgx.CollectRows(trows, pgx.RowToStructByPos[AttackTactic])
	if err != nil {
		return nil, nil, err
	}
	qrows, err := s.pool.Query(ctx, `
		SELECT id, name, '', tactics, is_sub, parent, platforms
		FROM attack_domain_technique WHERE domain = $1 ORDER BY id`, domain)
	if err != nil {
		return nil, nil, err
	}
	defer qrows.Close()
	techs := []AttackDomainTechnique{}
	for qrows.Next() {
		var t AttackDomainTechnique
		if err := qrows.Scan(&t.ID, &t.Name, &t.Description, &t.Tactics, &t.IsSub, &t.Parent, &t.Platforms); err != nil {
			return nil, nil, err
		}
		techs = append(techs, t)
	}
	return tactics, techs, qrows.Err()
}

// DomainTechnique returns one technique in a domain plus its sub-techniques.
func (s *Store) DomainTechnique(ctx context.Context, domain, id string) (*AttackDomainTechnique, []AttackDomainTechnique, error) {
	var t AttackDomainTechnique
	err := s.pool.QueryRow(ctx, `
		SELECT id, name, description, tactics, is_sub, parent, url, platforms
		FROM attack_domain_technique WHERE domain = $1 AND id = $2`, domain, id).
		Scan(&t.ID, &t.Name, &t.Description, &t.Tactics, &t.IsSub, &t.Parent, &t.URL, &t.Platforms)
	if err != nil {
		return nil, nil, err
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, name, description, tactics, is_sub, parent, url, platforms
		FROM attack_domain_technique WHERE domain = $1 AND parent = $2 ORDER BY id`, domain, id)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	subs := []AttackDomainTechnique{}
	for rows.Next() {
		var s AttackDomainTechnique
		if err := rows.Scan(&s.ID, &s.Name, &s.Description, &s.Tactics, &s.IsSub, &s.Parent, &s.URL, &s.Platforms); err != nil {
			return nil, nil, err
		}
		subs = append(subs, s)
	}
	return &t, subs, rows.Err()
}
