-- +goose Up

-- A client is an engagement, not only a tenant id: what the work is, who
-- the contact is, the scope, when it started, where onboarding stands, and
-- the onboarding steps someone confirmed by hand (steps: {key: {at, by}}).
ALTER TABLE client
    ADD COLUMN engagement    text NOT NULL DEFAULT '',
    ADD COLUMN contact_name  text NOT NULL DEFAULT '',
    ADD COLUMN contact_email text NOT NULL DEFAULT '',
    ADD COLUMN scope         text NOT NULL DEFAULT '',
    ADD COLUMN started_on    date,
    ADD COLUMN status        text NOT NULL DEFAULT 'onboarding', -- onboarding | active | paused | offboarded
    ADD COLUMN steps         jsonb NOT NULL DEFAULT '{}';

-- +goose Down

ALTER TABLE client DROP COLUMN engagement, DROP COLUMN contact_name, DROP COLUMN contact_email,
    DROP COLUMN scope, DROP COLUMN started_on, DROP COLUMN status, DROP COLUMN steps;
