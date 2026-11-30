package db

import (
	"context"
	"encoding/json"
)

// OpenCRETopic is one OpenCRE topic with its standard links (as raw JSON, the
// shape the source produced: [{name, section, hyperlink}]).
type OpenCRETopic struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Group     string          `json:"group"`
	Standards json.RawMessage `json:"standards"`
}

// OpenCRERow is the ingestion shape.
type OpenCRERow struct {
	ID        string
	Name      string
	Group     string
	Standards []byte // JSON array
}

// ReplaceOpenCRE makes the opencre_topic table equal to rows.
func (s *Store) ReplaceOpenCRE(ctx context.Context, rows []OpenCRERow) (inserted, updated, deleted int, err error) {
	data := make([][]any, len(rows))
	for i, r := range rows {
		std := r.Standards
		if len(std) == 0 {
			std = []byte("[]")
		}
		data[i] = []any{r.ID, r.Name, r.Group, std}
	}
	return s.replaceSnapshot(ctx, snapshot{
		table:   "opencre_topic",
		columns: []string{"id", "name", "grp", "standards"},
		key:     []string{"id"},
		rows:    data,
	})
}

// ListOpenCRE returns every topic, ordered by group then name.
func (s *Store) ListOpenCRE(ctx context.Context) ([]OpenCRETopic, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, grp, standards FROM opencre_topic ORDER BY grp, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OpenCRETopic{}
	for rows.Next() {
		var t OpenCRETopic
		if err := rows.Scan(&t.ID, &t.Name, &t.Group, &t.Standards); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
