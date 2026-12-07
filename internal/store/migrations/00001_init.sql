-- +goose Up
CREATE TABLE watch (
    fqdn     text PRIMARY KEY,
    source   text NOT NULL DEFAULT '',
    added_at timestamptz NOT NULL DEFAULT now()
);

-- next_index is NULL until the first checkpoint has been seen.
CREATE TABLE logs (
    log_id               text PRIMARY KEY,
    url                  text NOT NULL,
    next_index           bigint,
    last_checkpoint_size bigint NOT NULL DEFAULT 0,
    last_success_at      timestamptz,
    last_error           text,
    last_error_at        timestamptz
);

CREATE TABLE certs (
    sha256        text PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    serial        text NOT NULL,
    issuer        text NOT NULL,
    not_before    timestamptz NOT NULL,
    not_after     timestamptz NOT NULL,
    dns_names     text[] NOT NULL DEFAULT '{}',
    is_precert    boolean NOT NULL,
    first_seen_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX certs_not_before_idx ON certs (not_before DESC);

CREATE TABLE sightings (
    sha256        text NOT NULL REFERENCES certs (sha256),
    log_id        text NOT NULL,
    leaf_index    bigint NOT NULL,
    log_timestamp timestamptz NOT NULL,
    PRIMARY KEY (sha256, log_id)
);

-- The primary key's leading column serves as the index on fqdn.
CREATE TABLE hits (
    fqdn   text NOT NULL,
    sha256 text NOT NULL REFERENCES certs (sha256),
    PRIMARY KEY (fqdn, sha256)
);

-- +goose Down
DROP TABLE hits;
DROP TABLE sightings;
DROP TABLE certs;
DROP TABLE logs;
DROP TABLE watch;
