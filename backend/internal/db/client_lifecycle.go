package db

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// Client lifecycle: the client event log, offboarding (revoke access, stop
// alert channels, retire assets so scanning stops) and reactivation, which
// undoes exactly what the last offboarding changed.

type ClientEvent struct {
	At      time.Time       `json:"at"`
	Actor   string          `json:"actor"`
	Kind    string          `json:"kind"`
	Summary string          `json:"summary"`
	Detail  json.RawMessage `json:"detail"`
}

func (s *Store) LogClientEvent(ctx context.Context, clientID int64, actor, kind, summary string, detail any) error {
	if detail == nil {
		detail = map[string]any{}
	}
	b, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO client_event (client_id, actor, kind, summary, detail) VALUES ($1, $2, $3, $4, $5)`, clientID, actor, kind, summary, b)
	return err
}

func (s *Store) ClientEvents(ctx context.Context, clientID int64, limit int) ([]ClientEvent, error) {
	rows, err := s.pool.Query(ctx, `SELECT at, actor, kind, summary, detail FROM client_event WHERE client_id = $1 ORDER BY at DESC, id DESC LIMIT $2`, clientID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ClientEvent{}
	for rows.Next() {
		var e ClientEvent
		if err := rows.Scan(&e.At, &e.Actor, &e.Kind, &e.Summary, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// OffboardOptions says what offboarding does besides marking the client.
type OffboardOptions struct {
	Reason          string `json:"reason"`
	RevokeAccess    bool   `json:"revoke_access"`
	DisableChannels bool   `json:"disable_channels"`
	RetireAssets    bool   `json:"retire_assets"`
}

// OffboardResult lists what was changed, so reactivation can undo it.
type OffboardResult struct {
	RevokedUsers     []int64 `json:"revoked_users"`
	DisabledChannels []int64 `json:"disabled_channels"`
	RetiredAssets    []int64 `json:"retired_assets"`
}

func collectIDs(ctx context.Context, s *Store, q string, args ...any) ([]int64, error) {
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) OffboardClient(ctx context.Context, id int64, o OffboardOptions, actor string) (*OffboardResult, error) {
	res := &OffboardResult{RevokedUsers: []int64{}, DisabledChannels: []int64{}, RetiredAssets: []int64{}}
	var err error
	if o.RevokeAccess {
		if res.RevokedUsers, err = collectIDs(ctx, s, `DELETE FROM user_client WHERE client_id = $1 RETURNING user_id`, id); err != nil {
			return nil, err
		}
	}
	if o.DisableChannels {
		if res.DisabledChannels, err = collectIDs(ctx, s, `UPDATE channel SET enabled = false WHERE client_id = $1 AND enabled RETURNING id`, id); err != nil {
			return nil, err
		}
	}
	if o.RetireAssets {
		if res.RetiredAssets, err = collectIDs(ctx, s, `UPDATE asset SET status = 'retired', updated_at = now() WHERE client_id = $1 AND status = 'active' RETURNING id`, id); err != nil {
			return nil, err
		}
		for _, a := range res.RetiredAssets {
			if _, err := s.pool.Exec(ctx, `INSERT INTO asset_change (asset_id, actor, field, old, new) VALUES ($1, $2, 'status', 'active', 'retired')`, a, actor); err != nil {
				return nil, err
			}
		}
	}
	if _, err := s.pool.Exec(ctx, `UPDATE client SET status = 'offboarded', offboarded_at = now(), offboard_reason = $2 WHERE id = $1`, id, o.Reason); err != nil {
		return nil, err
	}
	summary := fmt.Sprintf("Offboarded: %d users lost access, %d channels disabled, %d assets retired", len(res.RevokedUsers), len(res.DisabledChannels), len(res.RetiredAssets))
	if o.Reason != "" {
		summary += " — " + o.Reason
	}
	return res, s.LogClientEvent(ctx, id, actor, "offboard", summary, res)
}

// ReactivateClient sets the client back to active. With restore it undoes
// the last offboarding: access, channels and retired assets come back.
func (s *Store) ReactivateClient(ctx context.Context, id int64, restore bool, actor string) error {
	restored := OffboardResult{RevokedUsers: []int64{}, DisabledChannels: []int64{}, RetiredAssets: []int64{}}
	if restore {
		var raw []byte
		err := s.pool.QueryRow(ctx, `SELECT detail FROM client_event WHERE client_id = $1 AND kind = 'offboard' ORDER BY at DESC, id DESC LIMIT 1`, id).Scan(&raw)
		if err == nil {
			var last OffboardResult
			_ = json.Unmarshal(raw, &last)
			for _, u := range last.RevokedUsers {
				if _, err := s.pool.Exec(ctx, `INSERT INTO user_client (user_id, client_id) SELECT $1, $2 WHERE EXISTS (SELECT 1 FROM app_user WHERE id = $1) ON CONFLICT DO NOTHING`, u, id); err != nil {
					return err
				}
				restored.RevokedUsers = append(restored.RevokedUsers, u)
			}
			if len(last.DisabledChannels) > 0 {
				ids, err := collectIDs(ctx, s, `UPDATE channel SET enabled = true WHERE client_id = $1 AND id = ANY($2) RETURNING id`, id, last.DisabledChannels)
				if err != nil {
					return err
				}
				restored.DisabledChannels = ids
			}
			if len(last.RetiredAssets) > 0 {
				ids, err := collectIDs(ctx, s, `UPDATE asset SET status = 'active', updated_at = now() WHERE client_id = $1 AND id = ANY($2) AND status = 'retired' RETURNING id`, id, last.RetiredAssets)
				if err != nil {
					return err
				}
				for _, a := range ids {
					if _, err := s.pool.Exec(ctx, `INSERT INTO asset_change (asset_id, actor, field, old, new) VALUES ($1, $2, 'status', 'retired', 'active')`, a, actor); err != nil {
						return err
					}
				}
				restored.RetiredAssets = ids
			}
		}
	}
	if _, err := s.pool.Exec(ctx, `UPDATE client SET status = 'active', offboarded_at = NULL, offboard_reason = '' WHERE id = $1`, id); err != nil {
		return err
	}
	summary := "Reactivated"
	if restore {
		summary = fmt.Sprintf("Reactivated: %d users, %d channels and %d assets restored", len(restored.RevokedUsers), len(restored.DisabledChannels), len(restored.RetiredAssets))
	}
	return s.LogClientEvent(ctx, id, actor, "reactivate", summary, restored)
}

// UserEmail returns a user's email (for event summaries).
func (s *Store) UserEmail(ctx context.Context, id int64) (string, error) {
	var e string
	err := s.pool.QueryRow(ctx, `SELECT email FROM app_user WHERE id = $1`, id).Scan(&e)
	return e, err
}
