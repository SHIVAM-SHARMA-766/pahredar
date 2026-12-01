package db

import (
	"context"
	"sort"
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
	Type       string // ip | domain | url | hash
	Source     string
	Query      string // substring of value or malware
	Malware    string // exact malware family
	ThreatType string // exact threat type
	Limit      int
	Offset     int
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
	if f.Malware != "" {
		add("malware = $"+strconv.Itoa(len(args)+1), f.Malware)
	}
	if f.ThreatType != "" {
		add("threat_type = $"+strconv.Itoa(len(args)+1), f.ThreatType)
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
		FROM ioc WHERE `+cond+` ORDER BY COALESCE(last_seen, first_seen) DESC NULLS LAST, id DESC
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

// IOCInsights is the threat-intel overview: which malware families and threat
// types the indicators belong to, how many arrived per day, and how fresh and
// confident the feed is.
type IOCInsights struct {
	Malware        []IOCFamily  `json:"malware"`
	ThreatTypes    []NamedCount `json:"threat_types"`
	Daily          []NamedCount `json:"daily"` // name = YYYY-MM-DD, by first_seen, last 30 days
	New24h         int          `json:"new_24h"`
	New7d          int          `json:"new_7d"`
	HighConfidence int          `json:"high_confidence"` // confidence >= 75
	LastSynced     *time.Time   `json:"last_synced"`
}

type NamedCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// IOCFamily is a malware family with its indicator count split by type.
type IOCFamily struct {
	Name   string         `json:"name"`
	Count  int            `json:"count"`
	ByType map[string]int `json:"by_type"`
}

func (s *Store) IOCInsights(ctx context.Context) (*IOCInsights, error) {
	out := &IOCInsights{Malware: []IOCFamily{}, ThreatTypes: []NamedCount{}, Daily: []NamedCount{}}
	rows, err := s.pool.Query(ctx, `
		SELECT malware, type, count(*) FROM ioc
		WHERE malware <> '' AND malware IN (
			SELECT malware FROM ioc WHERE malware <> '' GROUP BY malware ORDER BY count(*) DESC LIMIT 12)
		GROUP BY 1, 2`)
	if err != nil {
		return nil, err
	}
	fam := map[string]*IOCFamily{}
	order := []string{}
	for rows.Next() {
		var m, t string
		var n int
		if err := rows.Scan(&m, &t, &n); err != nil {
			rows.Close()
			return nil, err
		}
		f, ok := fam[m]
		if !ok {
			f = &IOCFamily{Name: m, ByType: map[string]int{}}
			fam[m] = f
			order = append(order, m)
		}
		f.ByType[t] += n
		f.Count += n
	}
	rows.Close()
	for _, m := range order {
		out.Malware = append(out.Malware, *fam[m])
	}
	sort.Slice(out.Malware, func(i, j int) bool { return out.Malware[i].Count > out.Malware[j].Count })

	named := func(q string) ([]NamedCount, error) {
		rows, err := s.pool.Query(ctx, q)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		res := []NamedCount{}
		for rows.Next() {
			var c NamedCount
			if err := rows.Scan(&c.Name, &c.Count); err != nil {
				return nil, err
			}
			res = append(res, c)
		}
		return res, rows.Err()
	}
	if out.ThreatTypes, err = named(`SELECT threat_type, count(*) FROM ioc WHERE threat_type <> '' GROUP BY 1 ORDER BY 2 DESC LIMIT 8`); err != nil {
		return nil, err
	}
	if out.Daily, err = named(`
		SELECT to_char(d, 'YYYY-MM-DD'), COALESCE(n, 0)::int
		FROM generate_series(current_date - 29, current_date, interval '1 day') d
		LEFT JOIN (SELECT first_seen::date AS day, count(*) AS n FROM ioc WHERE first_seen >= current_date - 29 GROUP BY 1) c ON c.day = d::date
		ORDER BY d`); err != nil {
		return nil, err
	}
	err = s.pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE first_seen > now() - interval '24 hours'),
		       count(*) FILTER (WHERE first_seen > now() - interval '7 days'),
		       count(*) FILTER (WHERE confidence >= 75),
		       max(synced_at)
		FROM ioc`).Scan(&out.New24h, &out.New7d, &out.HighConfidence, &out.LastSynced)
	return out, err
}
