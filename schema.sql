-- Cloudflare D1 SQLite Schema for EU CRA Article 14 SLA Vault

CREATE TABLE IF NOT EXISTS entitlements (
  external_subscription_id TEXT PRIMARY KEY,
  customer_email TEXT NOT NULL,
  tier TEXT NOT NULL,
  mor_provider TEXT NOT NULL,
  creem_license_key TEXT,
  expires_epoch INTEGER NOT NULL,
  created_at_utc TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_entitlements_email ON entitlements(customer_email);

CREATE TABLE IF NOT EXISTS sbom_releases (
  release_id TEXT PRIMARY KEY,
  customer_email TEXT NOT NULL,
  product_name TEXT NOT NULL,
  product_version TEXT NOT NULL,
  cyclonedx_sha256 TEXT NOT NULL,
  component_count INTEGER NOT NULL,
  uploaded_at_utc TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sbom_releases_email ON sbom_releases(customer_email);

CREATE TABLE IF NOT EXISTS sla_audit_events (
  incident_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  event_type TEXT NOT NULL,
  timestamp_utc TEXT NOT NULL,
  actor TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL,
  PRIMARY KEY (incident_id, seq)
);

CREATE INDEX IF NOT EXISTS idx_sla_events_incident ON sla_audit_events(incident_id);
