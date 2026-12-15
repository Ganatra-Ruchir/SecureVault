CREATE TABLE IF NOT EXISTS guardian_records_v1 (
    vault_id BLOB NOT NULL CHECK(length(vault_id) = 16),
    record_id BLOB NOT NULL CHECK(length(record_id) = 16),
    collection INTEGER NOT NULL CHECK(collection BETWEEN 1 AND 4),
    kind INTEGER NOT NULL CHECK(kind BETWEEN 1 AND 65535),
    schema_version INTEGER NOT NULL CHECK(schema_version BETWEEN 1 AND 65535),
    revision INTEGER NOT NULL CHECK(revision > 0),
    ciphertext BLOB NOT NULL CHECK(length(ciphertext) BETWEEN 40 AND 1048616),
    PRIMARY KEY(vault_id, record_id)
) WITHOUT ROWID, STRICT;
