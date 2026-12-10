CREATE TABLE IF NOT EXISTS cve_records (
    id VARCHAR(32) PRIMARY KEY,
    title CLOB NOT NULL,
    summary CLOB NOT NULL,
    severity VARCHAR(20) NOT NULL,
    cvss_score DOUBLE,
    published_date DATE,
    published_at TIMESTAMP WITH TIME ZONE,
    affected CLOB NOT NULL,
    source_url VARCHAR(1000) NOT NULL,
    last_modified_at TIMESTAMP NOT NULL
);

ALTER TABLE cve_records ALTER COLUMN title CLOB;
ALTER TABLE cve_records
    ADD COLUMN IF NOT EXISTS published_at TIMESTAMP WITH TIME ZONE;

CREATE INDEX IF NOT EXISTS idx_cve_records_published_date
    ON cve_records (published_date);

CREATE INDEX IF NOT EXISTS idx_cve_records_published_at
    ON cve_records (published_at);

CREATE TABLE IF NOT EXISTS cve_sync_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_successful_sync_at TIMESTAMP,
    last_sync_attempt_at TIMESTAMP,
    delta_log_etag VARCHAR(512),
    last_error CLOB,
    last_sync_record_count INTEGER NOT NULL DEFAULT 0
);

ALTER TABLE cve_sync_state
    ADD COLUMN IF NOT EXISTS last_sync_attempt_at TIMESTAMP;

UPDATE cve_sync_state
SET last_sync_attempt_at = last_successful_sync_at
WHERE last_sync_attempt_at IS NULL AND last_successful_sync_at IS NOT NULL;

INSERT INTO cve_sync_state (id)
SELECT 1
WHERE NOT EXISTS (SELECT 1 FROM cve_sync_state WHERE id = 1);

CREATE TABLE IF NOT EXISTS users (
    username VARCHAR(50) NOT NULL PRIMARY KEY,
    password VARCHAR(500) NOT NULL,
    enabled BOOLEAN NOT NULL,
    credential_version BIGINT NOT NULL DEFAULT 0
);

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS credential_version BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS authorities (
    username VARCHAR(50) NOT NULL,
    authority VARCHAR(50) NOT NULL,
    CONSTRAINT fk_authorities_users FOREIGN KEY (username) REFERENCES users (username) ON DELETE CASCADE,
    CONSTRAINT uq_authorities UNIQUE (username, authority)
);

UPDATE authorities
SET authority = 'ROLE_USER'
WHERE authority = 'ROLE_ANALYST';
