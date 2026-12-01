-- +goose Up

-- Client lifecycle: when and why a client was offboarded, and a log of the
-- client-level events (status changes, access granted or revoked, steps
-- confirmed, imports and exports, offboarding actions) next to the
-- per-asset change history.
ALTER TABLE client
    ADD COLUMN offboarded_at  timestamptz,
    ADD COLUMN offboard_reason text NOT NULL DEFAULT '';

CREATE TABLE client_event (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    client_id bigint NOT NULL REFERENCES client(id) ON DELETE CASCADE,
    at        timestamptz NOT NULL DEFAULT now(),
    actor     text NOT NULL DEFAULT '',
    kind      text NOT NULL,           -- created, status, profile, access, step, import, export, offboard, reactivate
    summary   text NOT NULL DEFAULT '',
    detail    jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX client_event_client_idx ON client_event (client_id, at DESC);

-- +goose Down

DROP TABLE client_event;
ALTER TABLE client DROP COLUMN offboarded_at, DROP COLUMN offboard_reason;
