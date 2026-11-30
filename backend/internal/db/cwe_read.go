package db

import (
	"context"
	"encoding/json"
	"strings"
)

// CWEItem is a weakness in the CWE explorer: id, name, description, and how many
// tracked CVEs are classified with it.
type CWEItem struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	CVECount    int    `json:"cve_count"`
}

// ListCWEs returns weaknesses matching an optional query (id or name substring),
// ordered by how many tracked CVEs reference each (most-used first), capped.
func (s *Store) ListCWEs(ctx context.Context, query string, limit int) ([]CWEItem, error) {
	if limit <= 0 || limit > 1000 {
		limit = 300
	}
	args := []any{limit}
	where := ""
	if q := strings.TrimSpace(query); q != "" {
		args = append(args, "%"+strings.ToLower(q)+"%")
		where = "WHERE lower(c.id) LIKE $2 OR lower(c.name) LIKE $2"
	}
	rows, err := s.pool.Query(ctx, `
		SELECT c.id, c.name, c.description, COALESCE(cc.n, 0) AS cve_count
		FROM cwe c LEFT JOIN cwe_count cc ON cc.cwe_id = c.id
		`+where+`
		ORDER BY cve_count DESC, c.id
		LIMIT $1`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CWEItem{}
	for rows.Next() {
		var c CWEItem
		if err := rows.Scan(&c.ID, &c.Name, &c.Description, &c.CVECount); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CWEDetail is one weakness with its full parsed detail + matching-CVE count.
type CWEDetail struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Detail      json.RawMessage `json:"detail"`
	CVECount    int             `json:"cve_count"`
}

// GetCWE returns one weakness with its full detail JSON and matching-CVE count.
func (s *Store) GetCWE(ctx context.Context, id string) (*CWEDetail, error) {
	var c CWEDetail
	err := s.pool.QueryRow(ctx, `
		SELECT c.id, c.name, c.description, c.detail, COALESCE(cc.n, 0) AS cve_count
		FROM cwe c LEFT JOIN cwe_count cc ON cc.cwe_id = c.id
		WHERE c.id = $1`, id).Scan(&c.ID, &c.Name, &c.Description, &c.Detail, &c.CVECount)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// RefreshCWECounts recomputes the CWE → matching-CVE counts in one pass over the
// cve table (instead of a per-row subquery at read time).
func (s *Store) RefreshCWECounts(ctx context.Context) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `TRUNCATE cwe_count`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO cwe_count (cwe_id, n)
		SELECT unnest(cwe_ids) AS cwe_id, count(*) FROM cve
		WHERE cwe_ids IS NOT NULL AND array_length(cwe_ids, 1) > 0
		GROUP BY 1`); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
