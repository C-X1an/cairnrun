PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS run_metadata (
    run_id TEXT PRIMARY KEY REFERENCES runs(id),
    input_object_id TEXT NOT NULL REFERENCES objects(id),
    output_handle INTEGER,
    fuel_limit INTEGER NOT NULL CHECK(fuel_limit >= 0),
    wall_timeout_ms INTEGER NOT NULL CHECK(wall_timeout_ms > 0),
    memory_bytes INTEGER NOT NULL CHECK(memory_bytes > 0),
    exit_code INTEGER,
    error_code TEXT,
    error_message TEXT,
    fuel_consumed INTEGER NOT NULL DEFAULT 0 CHECK(fuel_consumed >= 0),
    invalid_calls INTEGER NOT NULL DEFAULT 0 CHECK(invalid_calls >= 0),
    updated_ms INTEGER NOT NULL,
    exported INTEGER NOT NULL DEFAULT 0 CHECK(exported IN (0, 1))
);
CREATE TABLE IF NOT EXISTS modules (
    digest TEXT PRIMARY KEY,
    size_bytes INTEGER NOT NULL CHECK(size_bytes > 0 AND size_bytes <= 16777216),
    abi_version TEXT NOT NULL,
    imports_json TEXT NOT NULL,
    registered_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS call_details (
    run_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    operation TEXT NOT NULL CHECK(operation IN ('input_read','object_read','object_write','emit')),
    handle INTEGER NOT NULL CHECK(handle >= 0),
    object_id TEXT NOT NULL,
    offset_bytes INTEGER NOT NULL CHECK(offset_bytes >= 0),
    req_len INTEGER NOT NULL CHECK(req_len >= 0),
    bytes_charged INTEGER NOT NULL CHECK(bytes_charged >= 0),
    committed_ms INTEGER NOT NULL,
    PRIMARY KEY(run_id, ordinal),
    FOREIGN KEY(run_id, ordinal) REFERENCES calls(run_id, ordinal)
);
CREATE INDEX IF NOT EXISTS transitions_run_seq ON transitions(run_id, seq);
CREATE INDEX IF NOT EXISTS transitions_grant_seq ON transitions(grant_id, seq);
-- Backfill pre-existing v1 runs and calls so INNER JOIN queries never hide migrated history (H-09).
INSERT OR IGNORE INTO run_metadata(
    run_id, input_object_id, output_handle, fuel_limit, wall_timeout_ms, memory_bytes,
    fuel_consumed, invalid_calls, updated_ms, exported
)
SELECT
    r.id,
    COALESCE(
        (SELECT h.object_id FROM handles h WHERE h.run_id = r.id AND h.handle = 0),
        (SELECT o.id FROM objects o WHERE o.digest = r.input_digest LIMIT 1)
    ),
    NULL,
    10000000,
    2000,
    67108864,
    0,
    0,
    r.created_ms,
    0
FROM runs r
WHERE EXISTS (
    SELECT 1 FROM handles h WHERE h.run_id = r.id AND h.handle = 0
) OR EXISTS (
    SELECT 1 FROM objects o WHERE o.digest = r.input_digest
);
INSERT OR IGNORE INTO call_details(
    run_id, ordinal, operation, handle, object_id, offset_bytes, req_len, bytes_charged, committed_ms
)
SELECT
    c.run_id,
    c.ordinal,
    'object_read',
    0,
    COALESCE((SELECT h.object_id FROM handles h WHERE h.run_id = c.run_id AND h.handle = 0), 'migrated'),
    0,
    length(c.response),
    length(c.response),
    COALESCE((SELECT r.created_ms FROM runs r WHERE r.id = c.run_id), 0)
FROM calls c;
