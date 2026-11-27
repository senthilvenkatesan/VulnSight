import os, time
from contextlib import contextmanager
import psycopg
from psycopg.rows import dict_row

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    f"postgresql://{os.getenv('POSTGRES_USER','vulnsight')}:{os.getenv('POSTGRES_PASSWORD','change-me')}"
    f"@{os.getenv('POSTGRES_HOST','localhost')}:{os.getenv('POSTGRES_PORT','5432')}/{os.getenv('POSTGRES_DB','vulnsight')}"
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS assessments(
 id BIGSERIAL PRIMARY KEY,
 name TEXT NOT NULL,
 target TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'queued',
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 completed_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS assets(
 id BIGSERIAL PRIMARY KEY,
 assessment_id BIGINT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
 ip TEXT NOT NULL,
 hostname TEXT,
 os TEXT,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS services(
 id BIGSERIAL PRIMARY KEY,
 asset_id BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
 port INTEGER NOT NULL,
 protocol TEXT,
 service TEXT,
 product TEXT,
 version TEXT,
 cpe TEXT,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS findings(
 id BIGSERIAL PRIMARY KEY,
 assessment_id BIGINT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
 asset_id BIGINT REFERENCES assets(id) ON DELETE SET NULL,
 service_id BIGINT REFERENCES services(id) ON DELETE SET NULL,
 title TEXT NOT NULL,
 severity TEXT NOT NULL,
 cve TEXT,
 cwe TEXT,
 cvss DOUBLE PRECISION,
 epss DOUBLE PRECISION,
 epss_percentile DOUBLE PRECISION,
 kev BOOLEAN NOT NULL DEFAULT FALSE,
 priority DOUBLE PRECISION,
 confidence DOUBLE PRECISION DEFAULT 0,
 status TEXT DEFAULT 'Potential',
 evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
 impact TEXT,
 remediation TEXT,
 references_json JSONB NOT NULL DEFAULT '[]'::jsonb,
 ai_summary TEXT,
 ai_validation TEXT,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS validations(
 id BIGSERIAL PRIMARY KEY,
 finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
 status TEXT NOT NULL,
 confidence DOUBLE PRECISION NOT NULL,
 summary TEXT NOT NULL,
 provider TEXT NOT NULL DEFAULT 'deterministic',
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS scan_events(
 id BIGSERIAL PRIMARY KEY,
 assessment_id BIGINT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
 event_type TEXT NOT NULL,
 message TEXT NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id);
CREATE INDEX IF NOT EXISTS idx_services_product ON services(product);
CREATE INDEX IF NOT EXISTS idx_findings_cve ON findings(cve);
"""

def connect():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)

def init_db():
    last = None
    for _ in range(30):
        try:
            with connect() as con:
                con.execute(SCHEMA)
                con.commit()
            return
        except Exception as e:
            last = e
            time.sleep(2)
    raise last

@contextmanager
def get_db():
    with connect() as con:
        yield con
