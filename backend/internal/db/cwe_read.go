package db

import (
	"context"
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
		SELECT c.id, c.name, c.description,
		       (SELECT count(*) FROM cve v WHERE v.cwe_ids @> ARRAY[c.id]::text[]) AS cve_count
		FROM cwe c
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
