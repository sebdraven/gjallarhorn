-- +goose Up
ALTER TABLE logs
    ADD COLUMN consecutive_failures integer NOT NULL DEFAULT 0,
    ADD COLUMN last_checkpoint_at timestamptz;

-- +goose Down
ALTER TABLE logs
    DROP COLUMN last_checkpoint_at,
    DROP COLUMN consecutive_failures;
