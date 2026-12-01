package db

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// Client workflow: onboarding steps judged from the client's data, with a
// couple confirmed by hand, plus the numbers behind each step and the
// client's recent activity.

// ClientProfile is the editable engagement part of a client.
type ClientProfile struct {
	Name         string  `json:"name"`
	Notes        string  `json:"notes"`
	Engagement   string  `json:"engagement"`
	ContactName  string  `json:"contact_name"`
	ContactEmail string  `json:"contact_email"`
	Scope        string  `json:"scope"`
	StartedOn    *string `json:"started_on"`
	Status       string  `json:"status"`
}

func (s *Store) UpdateClientProfile(ctx context.Context, id int64, p ClientProfile) (Client, error) {
	if p.StartedOn != nil && *p.StartedOn == "" {
		p.StartedOn = nil
	}
	return scanClient(s.pool.QueryRow(ctx, `
		UPDATE client SET name = $2, notes = $3, engagement = $4, contact_name = $5, contact_email = $6, scope = $7,
			started_on = $8::date, status = $9
		WHERE id = $1 RETURNING `+clientCols(""), id, p.Name, p.Notes, p.Engagement, p.ContactName, p.ContactEmail, p.Scope, p.StartedOn, p.Status))
}

// SetClientStep records (or clears) a hand-confirmed onboarding step.
func (s *Store) SetClientStep(ctx context.Context, id int64, step string, done bool, by string) error {
	if done {
		v, _ := json.Marshal(map[string]any{"at": time.Now().UTC().Format(time.RFC3339), "by": by})
		_, err := s.pool.Exec(ctx, `UPDATE client SET steps = jsonb_set(steps, ARRAY[$2], $3::jsonb) WHERE id = $1`, id, step, string(v))
		return err
	}
	_, err := s.pool.Exec(ctx, `UPDATE client SET steps = steps - $2 WHERE id = $1`, id, step)
	return err
}

// ClientStep is one onboarding step and whether it is done.
type ClientStep struct {
	Key    string `json:"key"`
	Title  string `json:"title"`
	Done   bool   `json:"done"`
	Detail string `json:"detail"`
	Manual bool   `json:"manual"` // can be confirmed by hand
}

// ClientCounts are the numbers behind the steps.
type ClientCounts struct {
	Accounts        int            `json:"accounts"`
	Assets          int            `json:"assets"`
	ByKind          map[string]int `json:"by_kind"`
	Relations       int            `json:"relations"`
	SBOMTargets     int            `json:"sbom_targets"`   // applications + compute
	SBOMCovered     int            `json:"sbom_covered"`   // of those, with an SBOM
	WithoutOwner    int            `json:"without_owner"`  // assets with no owner
	ReviewDue       int            `json:"review_due"`     // not verified in 90 days
	Scannable       int            `json:"scannable"`      // domain/url/ip
	Scanned         int            `json:"scanned"`        // of those, scanned at least once
	Users           int            `json:"users"`          // users assigned to the client
	Channels        int            `json:"channels"`       // enabled alert channels
	OpenIncidents   int            `json:"open_incidents"` // not resolved
	UnreadAlerts    int            `json:"unread_alerts"`  // on the client's assets
	VulnerableComps int            `json:"vulnerable_components"`
	MatchedCVEs     int            `json:"matched_cves"`
	KEVs            int            `json:"kevs"`
}

type ClientUser struct {
	ID    int64  `json:"id"`
	Email string `json:"email"`
	Role  string `json:"role"`
}

type ClientActivity struct {
	At      time.Time `json:"at"`
	Actor   string    `json:"actor"`
	Field   string    `json:"field"`
	New     string    `json:"new"`
	AssetID int64     `json:"asset_id"`
	Asset   string    `json:"asset"`
	Kind    string    `json:"kind"`
}

type ClientOverview struct {
	Client   Client           `json:"client"`
	Steps    []ClientStep     `json:"steps"`
	Done     int              `json:"done"`
	Counts   ClientCounts     `json:"counts"`
	Users    []ClientUser     `json:"users"`
	Activity []ClientActivity `json:"activity"`
	Events   []ClientEvent    `json:"events"`
}

func (s *Store) ClientOverview(ctx context.Context, id int64) (*ClientOverview, error) {
	c, err := s.GetClient(ctx, id)
	if err != nil {
		return nil, err
	}
	var n ClientCounts
	err = s.pool.QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM account WHERE client_id = $1),
			(SELECT count(*) FROM asset WHERE client_id = $1),
			(SELECT count(*) FROM asset_relation r JOIN asset a ON a.id = r.from_id WHERE a.client_id = $1),
			(SELECT count(*) FROM asset WHERE client_id = $1 AND kind IN ('application', 'compute') AND status = 'active'),
			(SELECT count(*) FROM asset a WHERE client_id = $1 AND kind IN ('application', 'compute') AND status = 'active'
				AND EXISTS (SELECT 1 FROM sbom b WHERE b.asset_id = a.id)),
			(SELECT count(*) FROM asset WHERE client_id = $1 AND owner = '' AND status <> 'retired'),
			(SELECT count(*) FROM asset WHERE client_id = $1 AND status <> 'retired' AND (verified_at IS NULL OR verified_at < now() - interval '90 days')),
			(SELECT count(*) FROM asset WHERE client_id = $1 AND kind IN ('domain', 'url', 'ip') AND status = 'active'),
			(SELECT count(*) FROM asset WHERE client_id = $1 AND kind IN ('domain', 'url', 'ip') AND status = 'active' AND last_scan_id IS NOT NULL),
			(SELECT count(*) FROM user_client WHERE client_id = $1),
			(SELECT count(*) FROM channel WHERE client_id = $1 AND enabled),
			(SELECT count(*) FROM incident WHERE client_id = $1 AND resolved_at IS NULL),
			(SELECT count(*) FROM alert al JOIN asset a ON a.id = al.asset_id WHERE a.client_id = $1 AND al.read_at IS NULL),
			(SELECT coalesce(sum(b.vulnerable_count), 0) FROM sbom b WHERE b.client_id = $1
				AND b.id = (SELECT b2.id FROM sbom b2 WHERE b2.asset_id IS NOT DISTINCT FROM b.asset_id AND b2.client_id = $1 ORDER BY b2.created_at DESC LIMIT 1)),
			(SELECT count(*) FROM asset_cve ac JOIN asset a ON a.id = ac.asset_id WHERE a.client_id = $1),
			(SELECT count(*) FROM asset_cve ac JOIN asset a ON a.id = ac.asset_id WHERE a.client_id = $1 AND ac.kev)`, id).
		Scan(&n.Accounts, &n.Assets, &n.Relations, &n.SBOMTargets, &n.SBOMCovered, &n.WithoutOwner, &n.ReviewDue,
			&n.Scannable, &n.Scanned, &n.Users, &n.Channels, &n.OpenIncidents, &n.UnreadAlerts, &n.VulnerableComps, &n.MatchedCVEs, &n.KEVs)
	if err != nil {
		return nil, err
	}
	n.ByKind = map[string]int{}
	rows, err := s.pool.Query(ctx, `SELECT kind, count(*) FROM asset WHERE client_id = $1 GROUP BY kind`, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var k string
		var v int
		if err := rows.Scan(&k, &v); err != nil {
			rows.Close()
			return nil, err
		}
		n.ByKind[k] = v
	}
	rows.Close()

	var manual map[string]json.RawMessage
	_ = json.Unmarshal(c.Steps, &manual)
	confirmed := func(k string) bool { _, ok := manual[k]; return ok }

	plural := func(v int, one, many string) string {
		if v == 1 {
			return fmt.Sprintf("1 %s", one)
		}
		return fmt.Sprintf("%d %s", v, many)
	}
	steps := []ClientStep{
		{Key: "details", Title: "Engagement details", Done: c.Engagement != "" && c.ContactName != "",
			Detail: map[bool]string{true: c.Engagement, false: "Add what the engagement is and who the contact is."}[c.Engagement != "" && c.ContactName != ""]},
		{Key: "accounts", Title: "Accounts", Done: n.Accounts > 0,
			Detail: map[bool]string{true: plural(n.Accounts, "account", "accounts") + " — cloud, on-prem or SaaS", false: "Add the cloud accounts, on-prem sites and SaaS (DNS, CDN) the client uses."}[n.Accounts > 0]},
		{Key: "assets", Title: "Inventory", Done: n.Assets > 0,
			Detail: map[bool]string{true: plural(n.Assets, "asset", "assets") + " recorded", false: "Record the applications, APIs, servers, data, networks and DNS."}[n.Assets > 0]},
		{Key: "map", Title: "Relations & SBOMs", Done: n.Relations > 0 && n.SBOMTargets > 0 && n.SBOMCovered == n.SBOMTargets,
			Detail: fmt.Sprintf("%s · SBOM on %d of %d applications and servers", plural(n.Relations, "relation", "relations"), n.SBOMCovered, n.SBOMTargets)},
		{Key: "access", Title: "Owners & access", Manual: true, Done: n.Assets > 0 && n.WithoutOwner == 0 && (n.Users > 0 || confirmed("access")),
			Detail: fmt.Sprintf("%s without an owner · %s assigned", plural(n.WithoutOwner, "asset", "assets"), plural(n.Users, "user", "users"))},
		{Key: "monitoring", Title: "Monitoring", Manual: true, Done: n.Scannable > 0 && n.Scanned == n.Scannable && (n.Channels > 0 || confirmed("monitoring")),
			Detail: fmt.Sprintf("%d of %d domains, URLs and IPs scanned · %s", n.Scanned, n.Scannable, plural(n.Channels, "alert channel", "alert channels"))},
		{Key: "review", Title: "Inventory review", Done: n.Assets > 0 && n.ReviewDue == 0,
			Detail: map[bool]string{true: "Every asset verified in the last 90 days", false: plural(n.ReviewDue, "asset needs", "assets need") + " review (not verified in 90 days)"}[n.Assets > 0 && n.ReviewDue == 0]},
	}
	done := 0
	for _, st := range steps {
		if st.Done {
			done++
		}
	}

	users := []ClientUser{}
	urows, err := s.pool.Query(ctx, `SELECT u.id, u.email, u.role FROM app_user u JOIN user_client uc ON uc.user_id = u.id WHERE uc.client_id = $1 AND u.disabled_at IS NULL ORDER BY u.email`, id)
	if err != nil {
		return nil, err
	}
	for urows.Next() {
		var u ClientUser
		if err := urows.Scan(&u.ID, &u.Email, &u.Role); err != nil {
			urows.Close()
			return nil, err
		}
		users = append(users, u)
	}
	urows.Close()

	act := []ClientActivity{}
	arows, err := s.pool.Query(ctx, `
		SELECT ch.at, ch.actor, ch.field, ch.new, a.id, coalesce(nullif(a.label, ''), a.value), a.kind
		FROM asset_change ch JOIN asset a ON a.id = ch.asset_id
		WHERE a.client_id = $1 ORDER BY ch.at DESC, ch.id DESC LIMIT 25`, id)
	if err != nil {
		return nil, err
	}
	for arows.Next() {
		var x ClientActivity
		if err := arows.Scan(&x.At, &x.Actor, &x.Field, &x.New, &x.AssetID, &x.Asset, &x.Kind); err != nil {
			arows.Close()
			return nil, err
		}
		act = append(act, x)
	}
	arows.Close()

	events, err := s.ClientEvents(ctx, id, 40)
	if err != nil {
		return nil, err
	}
	return &ClientOverview{Client: c, Steps: steps, Done: done, Counts: n, Users: users, Activity: act, Events: events}, nil
}

func (s *Store) AddUserClient(ctx context.Context, userID, clientID int64) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO user_client (user_id, client_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, userID, clientID)
	return err
}

func (s *Store) RemoveUserClient(ctx context.Context, userID, clientID int64) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM user_client WHERE user_id = $1 AND client_id = $2`, userID, clientID)
	return err
}
