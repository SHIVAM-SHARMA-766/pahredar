-- +goose Up

-- Inventory: the asset section becomes a system of record, not only a list
-- of scan targets. A client has accounts (a cloud account or an on-prem
-- site, or a SaaS such as a DNS host); assets live in an account and carry
-- ownership, environment, lifecycle, free-form attributes and notes; assets
-- relate to each other (an app runs on a VM, a domain resolves to an IP);
-- every edit is kept as a change; and an SBOM belongs to the asset it
-- describes (each application, each VM).

CREATE TABLE account (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    client_id   bigint NOT NULL REFERENCES client(id) ON DELETE CASCADE,
    name        text NOT NULL,
    kind        text NOT NULL DEFAULT 'cloud',  -- cloud | onprem | saas
    provider    text NOT NULL DEFAULT '',       -- oci, aws, gcp, azure, hostinger, datacenter…
    external_id text NOT NULL DEFAULT '',       -- tenancy OCID, AWS account ID, …
    region      text NOT NULL DEFAULT '',
    description text NOT NULL DEFAULT '',
    attrs       jsonb NOT NULL DEFAULT '{}',
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (client_id, name)
);

ALTER TABLE asset
    ADD COLUMN account_id  bigint REFERENCES account(id) ON DELETE SET NULL,
    ADD COLUMN description text NOT NULL DEFAULT '',
    ADD COLUMN environment text NOT NULL DEFAULT '',        -- production | staging | development | shared
    ADD COLUMN owner       text NOT NULL DEFAULT '',
    ADD COLUMN criticality text NOT NULL DEFAULT '',        -- critical | high | medium | low
    ADD COLUMN status      text NOT NULL DEFAULT 'active',  -- active | planned | deprecated | retired
    ADD COLUMN attrs       jsonb NOT NULL DEFAULT '{}',
    ADD COLUMN notes       text NOT NULL DEFAULT '',
    ADD COLUMN source      text NOT NULL DEFAULT 'manual',  -- manual | import | discovered
    ADD COLUMN verified_at timestamptz,
    ADD COLUMN updated_at  timestamptz NOT NULL DEFAULT now();

CREATE INDEX asset_account_idx ON asset (account_id);

-- A directed link between two assets: from <kind> to, e.g. app runs_on vm.
CREATE TABLE asset_relation (
    from_id    bigint NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
    to_id      bigint NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
    kind       text NOT NULL,
    note       text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (from_id, to_id, kind),
    CHECK (from_id <> to_id)
);
CREATE INDEX asset_relation_to_idx ON asset_relation (to_id);

-- Every change to an asset: who, when, which field, from what to what.
CREATE TABLE asset_change (
    id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    asset_id bigint NOT NULL REFERENCES asset(id) ON DELETE CASCADE,
    at       timestamptz NOT NULL DEFAULT now(),
    actor    text NOT NULL DEFAULT '',
    field    text NOT NULL,
    old      text NOT NULL DEFAULT '',
    new      text NOT NULL DEFAULT ''
);
CREATE INDEX asset_change_asset_idx ON asset_change (asset_id, at DESC);

ALTER TABLE sbom
    ADD COLUMN asset_id bigint REFERENCES asset(id) ON DELETE CASCADE,
    ADD COLUMN version  text NOT NULL DEFAULT '',
    ADD COLUMN source   text NOT NULL DEFAULT '';
CREATE INDEX sbom_asset_idx ON sbom (asset_id, created_at DESC);

-- +goose Down

DROP INDEX sbom_asset_idx;
ALTER TABLE sbom DROP COLUMN asset_id, DROP COLUMN version, DROP COLUMN source;
DROP TABLE asset_change;
DROP TABLE asset_relation;
DROP INDEX asset_account_idx;
ALTER TABLE asset DROP COLUMN account_id, DROP COLUMN description, DROP COLUMN environment, DROP COLUMN owner,
    DROP COLUMN criticality, DROP COLUMN status, DROP COLUMN attrs, DROP COLUMN notes, DROP COLUMN source,
    DROP COLUMN verified_at, DROP COLUMN updated_at;
DROP TABLE account;
