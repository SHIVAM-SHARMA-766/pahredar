package db

import (
	"context"
	"strconv"
	"strings"
	"time"
)

// IOC is one threat-intelligence indicator of compromise.
type IOC struct {
	ID         int64      `json:"id"`
	Type       string     `json:"type"`
	Value      string     `json:"value"`
	Source     string     `json:"source"`
	ThreatType string     `json:"threat_type,omitempty"`
	Malware    string     `json:"malware,omitempty"`
	Confidence int        `json:"confidence"`
	Reference  string     `json:"reference,omitempty"`
	FirstSeen  *time.Time `json:"first_seen,omitempty"`
	LastSeen   *time.Time `json:"last_seen,omitempty"`
	SyncedAt   time.Time  `json:"synced_at"`
}

// UpsertIOCs inserts or refreshes indicators (deduped on type+value+source).
// Returns how many rows were newly inserted and how many updated.
func (s *Store) UpsertIOCs(ctx context.Context, iocs []IOC) (inserted, updated int, err error) {
	if len(iocs) == 0 {
		return 0, 0, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback(ctx)
	for _, i := range iocs {
		if i.Type == "" || i.Value == "" || i.Source == "" {
			continue
		}
		var isNew bool
		err := tx.QueryRow(ctx, `
			INSERT INTO ioc (type, value, source, threat_type, malware, confidence, reference, first_seen, last_seen, synced_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9, now())
			ON CONFLICT (type, value, source) DO UPDATE SET
				threat_type = EXCLUDED.threat_type,
				malware     = EXCLUDED.malware,
				confidence  = EXCLUDED.confidence,
				reference   = EXCLUDED.reference,
				last_seen   = COALESCE(EXCLUDED.last_seen, ioc.last_seen),
				synced_at   = now()
			RETURNING (xmax = 0)`,
			i.Type, i.Value, i.Source, i.ThreatType, i.Malware, i.Confidence, i.Reference, i.FirstSeen, i.LastSeen).Scan(&isNew)
		if err != nil {
			return inserted, updated, err
		}
		if isNew {
			inserted++
		} else {
			updated++
		}
	}
	return inserted, updated, tx.Commit(ctx)
}

// IOCFilter narrows an IOC listing.
type IOCFilter struct {
	Type   string // ip | domain | url | hash
	Source string
	Query  string // substring of value or malware
	Limit  int
	Offset int
}

// ListIOCs returns indicators newest-seen first, with the total match count.
func (s *Store) ListIOCs(ctx context.Context, f IOCFilter) ([]IOC, int, error) {
	where := []string{"1=1"}
	args := []any{}
	add := func(cond string, v any) { args = append(args, v); where = append(where, cond) }
	if f.Type != "" {
		add("type = $"+strconv.Itoa(len(args)+1), f.Type)
	}
	if f.Source != "" {
		add("source = $"+strconv.Itoa(len(args)+1), f.Source)
	}
	if f.Query != "" {
		args = append(args, "%"+strings.ToLower(f.Query)+"%")
		where = append(where, "(lower(value) LIKE $"+strconv.Itoa(len(args))+" OR lower(malware) LIKE $"+strconv.Itoa(len(args))+")")
	}
	cond := strings.Join(where, " AND ")

	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM ioc WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	args = append(args, limit, f.Offset)
	rows, err := s.pool.Query(ctx, `
		SELECT id, type, value, source, threat_type, malware, confidence, reference, first_seen, last_seen, synced_at
		FROM ioc WHERE `+cond+` ORDER BY last_seen DESC NULLS LAST, id DESC
		LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []IOC{}
	for rows.Next() {
		var i IOC
		if err := rows.Scan(&i.ID, &i.Type, &i.Value, &i.Source, &i.ThreatType, &i.Malware, &i.Confidence, &i.Reference, &i.FirstSeen, &i.LastSeen, &i.SyncedAt); err != nil {
			return nil, 0, err
		}
		out = append(out, i)
	}
	return out, total, rows.Err()
}

// IOCStats returns total counts plus a breakdown by type and by source.
func (s *Store) IOCStats(ctx context.Context) (total int, byType, bySource map[string]int, err error) {
	byType, bySource = map[string]int{}, map[string]int{}
	rows, err := s.pool.Query(ctx, `SELECT type, source, count(*) FROM ioc GROUP BY type, source`)
	if err != nil {
		return 0, nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var t, src string
		var n int
		if err := rows.Scan(&t, &src, &n); err != nil {
			return 0, nil, nil, err
		}
		byType[t] += n
		bySource[src] += n
		total += n
	}
	return total, byType, bySource, rows.Err()
}

// MatchIOC returns any indicators whose value exactly matches (for cross-
// referencing an asset's IPs/domains against known-malicious indicators).
func (s *Store) MatchIOC(ctx context.Context, value string) ([]IOC, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, type, value, source, threat_type, malware, confidence, reference, first_seen, last_seen, synced_at
		FROM ioc WHERE value = $1 ORDER BY last_seen DESC NULLS LAST`, value)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IOC{}
	for rows.Next() {
		var i IOC
		if err := rows.Scan(&i.ID, &i.Type, &i.Value, &i.Source, &i.ThreatType, &i.Malware, &i.Confidence, &i.Reference, &i.FirstSeen, &i.LastSeen, &i.SyncedAt); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}
