-- NexusClaw Real SQLite3 Live Relational Governance Schema (Module 22)
-- 100% Desensitized synthetic schema modeled on:
--   1. medical_device_enterprise (multi-region analytical sales DW)
--   2. custom_furniture_enterprise (store-scoped 3D measurement archive, after-sales tickets, discount HITL orders)

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

-- ============================================================================
-- TABLE 1: regional_sales_dw (6,000 rows across 4 regions)
-- Contains sensitive columns (distributor_rebate_cost, margin_pct) restricted
-- from regional analyst roles via both 5-layer RBAC and database-enforced views.
-- ============================================================================
CREATE TABLE IF NOT EXISTS regional_sales_dw (
  sale_id                 INTEGER PRIMARY KEY,
  order_code              TEXT    NOT NULL UNIQUE,
  region_id               TEXT    NOT NULL CHECK (region_id IN ('CN-EAST', 'CN-SOUTH', 'CN-NORTH', 'CN-WEST')),
  fiscal_quarter          TEXT    NOT NULL CHECK (fiscal_quarter IN ('2025-Q1', '2025-Q2', '2025-Q3', '2025-Q4', '2026-Q1', '2026-Q2', '2026-Q3', '2026-Q4')),
  device_category         TEXT    NOT NULL CHECK (device_category IN ('DIAGNOSTIC_IMAGING', 'PATIENT_MONITORING', 'SURGICAL_ROBOTICS', 'IVD_ANALYZER', 'ULTRASOUND')),
  channel_type            TEXT    NOT NULL CHECK (channel_type IN ('DIRECT_HOSPITAL', 'AUTHORIZED_DISTRIBUTOR', 'SERVICE_CONTRACT')),
  units_sold              INTEGER NOT NULL CHECK (units_sold > 0),
  revenue_cny             REAL    NOT NULL CHECK (revenue_cny >= 0),
  distributor_rebate_cost REAL    NOT NULL CHECK (distributor_rebate_cost >= 0),
  margin_pct              REAL    NOT NULL CHECK (margin_pct >= 0 AND margin_pct <= 100),
  updated_at              TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sales_region_quarter
  ON regional_sales_dw (region_id, fiscal_quarter);

CREATE INDEX IF NOT EXISTS idx_sales_region_category
  ON regional_sales_dw (region_id, device_category);

-- ============================================================================
-- TABLE 2: customer_3d_archive (2,500 rows across 10 stores)
-- Links store advisor, designer, 3D/VR plan version, sanitized summary,
-- and restricted PII vault reference.
-- ============================================================================
CREATE TABLE IF NOT EXISTS customer_3d_archive (
  archive_id        INTEGER PRIMARY KEY,
  customer_id       TEXT    NOT NULL UNIQUE,
  store_id          TEXT    NOT NULL CHECK (store_id IN (
    'STORE-01', 'STORE-02', 'STORE-03', 'STORE-04', 'STORE-05',
    'STORE-06', 'STORE-07', 'STORE-08', 'STORE-09', 'STORE-10'
  )),
  advisor_id        TEXT    NOT NULL,
  designer_id       TEXT    NOT NULL,
  stage             TEXT    NOT NULL CHECK (stage IN (
    'INITIAL_CONSULT', 'MEASUREMENT_3D', 'DESIGN_REVIEW',
    'CONTRACT_SIGNED', 'PRODUCTION', 'INSTALLATION', 'COMPLETED'
  )),
  vr_plan_version   INTEGER NOT NULL CHECK (vr_plan_version >= 1),
  sanitized_summary TEXT    NOT NULL,
  pii_vault_ref     TEXT    NOT NULL,
  updated_at        TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_archive_store_stage
  ON customer_3d_archive (store_id, stage);

CREATE INDEX IF NOT EXISTS idx_archive_store_customer
  ON customer_3d_archive (store_id, customer_id);

-- ============================================================================
-- TABLE 3: after_sales_tickets (1,500 rows linked via FK to customer_3d_archive)
-- Tracks remote video triage outcomes and onsite field engineer dispatch.
-- ============================================================================
CREATE TABLE IF NOT EXISTS after_sales_tickets (
  ticket_id                  INTEGER PRIMARY KEY,
  ticket_code                TEXT    NOT NULL UNIQUE,
  customer_id                TEXT    NOT NULL REFERENCES customer_3d_archive(customer_id) ON DELETE RESTRICT,
  store_id                   TEXT    NOT NULL CHECK (store_id IN (
    'STORE-01', 'STORE-02', 'STORE-03', 'STORE-04', 'STORE-05',
    'STORE-06', 'STORE-07', 'STORE-08', 'STORE-09', 'STORE-10'
  )),
  remote_video_triage_result TEXT    NOT NULL CHECK (remote_video_triage_result IN (
    'RESOLVED_REMOTELY', 'PART_REPLACEMENT_NEEDED',
    'CALIBRATION_ONSITE', 'HARDWARE_ADJUSTMENT_ONSITE', 'PENDING_VIDEO'
  )),
  onsite_required            INTEGER NOT NULL CHECK (onsite_required IN (0, 1)),
  engineer_id                TEXT    NOT NULL,
  status                     TEXT    NOT NULL CHECK (status IN ('OPEN', 'TRIAGED', 'DISPATCHED', 'RESOLVED', 'CLOSED')),
  created_at                 TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tickets_customer
  ON after_sales_tickets (customer_id);

CREATE INDEX IF NOT EXISTS idx_tickets_store_status
  ON after_sales_tickets (store_id, status);

-- ============================================================================
-- TABLE 4: discount_approval_orders (500 rows linked via FK to customer_3d_archive)
-- Target table for live HITL transactional writeback, ETag drift checks,
-- canonical SHA-256 TOCTOU defense, and 1-click post-commit rollback drills.
-- ============================================================================
CREATE TABLE IF NOT EXISTS discount_approval_orders (
  order_id        TEXT    PRIMARY KEY,
  customer_id     TEXT    NOT NULL REFERENCES customer_3d_archive(customer_id) ON DELETE RESTRICT,
  store_id        TEXT    NOT NULL CHECK (store_id IN (
    'STORE-01', 'STORE-02', 'STORE-03', 'STORE-04', 'STORE-05',
    'STORE-06', 'STORE-07', 'STORE-08', 'STORE-09', 'STORE-10'
  )),
  list_amount_cny REAL    NOT NULL CHECK (list_amount_cny > 0),
  discount_pct    REAL    NOT NULL CHECK (discount_pct >= 0 AND discount_pct <= 40),
  net_amount_cny  REAL    NOT NULL CHECK (net_amount_cny > 0),
  approval_status TEXT    NOT NULL CHECK (approval_status IN ('DRAFT', 'PENDING_HITL', 'APPROVED', 'REJECTED', 'ROLLED_BACK')),
  approved_by     TEXT,
  entity_etag     TEXT    NOT NULL,
  version         INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  updated_at      TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_orders_store_status
  ON discount_approval_orders (store_id, approval_status);

-- ============================================================================
-- TABLE 5: governance_audit_ledger (Persistent SHA-256 Hash-Chained Audit Log)
-- ============================================================================
CREATE TABLE IF NOT EXISTS governance_audit_ledger (
  audit_id        INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id        TEXT    NOT NULL UNIQUE,
  timestamp_iso   TEXT    NOT NULL,
  actor_id        TEXT    NOT NULL,
  actor_role      TEXT    NOT NULL,
  tenant_scope    TEXT    NOT NULL,
  action_type     TEXT    NOT NULL CHECK (action_type IN (
    'GENESIS_SEED', 'SQL_READ', 'ARCHIVE_JOIN_READ',
    'HITL_WRITE', 'POST_COMMIT_ROLLBACK', 'SECURITY_BLOCK', 'DEFENSE_IN_DEPTH_DRILL'
  )),
  target_resource TEXT    NOT NULL,
  decision        TEXT    NOT NULL CHECK (decision IN ('ALLOW', 'DENY', 'ROLLED_BACK')),
  reason_code     TEXT    NOT NULL,
  payload_hash    TEXT    NOT NULL,
  prev_hash       TEXT    NOT NULL,
  entry_hash      TEXT    NOT NULL UNIQUE
);

-- ============================================================================
-- TABLE 6: rollback_snapshots (Persistent Canonical Pre-Write Row Snapshots)
-- ============================================================================
CREATE TABLE IF NOT EXISTS rollback_snapshots (
  snapshot_id          TEXT PRIMARY KEY,
  tx_id                TEXT NOT NULL UNIQUE,
  table_name           TEXT NOT NULL,
  record_pk            TEXT NOT NULL,
  pre_image_json       TEXT NOT NULL,
  pre_image_sha256     TEXT NOT NULL,
  post_image_json      TEXT,
  post_image_sha256    TEXT,
  approval_params_hash TEXT NOT NULL,
  expected_etag        TEXT NOT NULL,
  status               TEXT NOT NULL CHECK (status IN ('CAPTURED', 'COMMITTED', 'ROLLED_BACK')),
  created_at           TEXT NOT NULL,
  rolled_back_at       TEXT
);

CREATE INDEX IF NOT EXISTS idx_snapshots_record_status
  ON rollback_snapshots (table_name, record_pk, status);

-- ============================================================================
-- DATABASE-ENFORCED REGION-SCOPED SQL VIEWS (medical_device_enterprise DW)
-- Physically project away distributor_rebate_cost and margin_pct AND enforce
-- hard region_id boundaries inside SQLite3 itself.
-- ============================================================================
CREATE VIEW IF NOT EXISTS v_sales_dw_cn_east AS
SELECT sale_id, order_code, region_id, fiscal_quarter, device_category,
       channel_type, units_sold, revenue_cny, updated_at
FROM regional_sales_dw
WHERE region_id = 'CN-EAST';

CREATE VIEW IF NOT EXISTS v_sales_dw_cn_south AS
SELECT sale_id, order_code, region_id, fiscal_quarter, device_category,
       channel_type, units_sold, revenue_cny, updated_at
FROM regional_sales_dw
WHERE region_id = 'CN-SOUTH';

CREATE VIEW IF NOT EXISTS v_sales_dw_cn_north AS
SELECT sale_id, order_code, region_id, fiscal_quarter, device_category,
       channel_type, units_sold, revenue_cny, updated_at
FROM regional_sales_dw
WHERE region_id = 'CN-NORTH';

CREATE VIEW IF NOT EXISTS v_sales_dw_cn_west AS
SELECT sale_id, order_code, region_id, fiscal_quarter, device_category,
       channel_type, units_sold, revenue_cny, updated_at
FROM regional_sales_dw
WHERE region_id = 'CN-WEST';

CREATE VIEW IF NOT EXISTS v_sales_dw_hq_summary AS
SELECT sale_id, order_code, region_id, fiscal_quarter, device_category,
       channel_type, units_sold, revenue_cny, updated_at
FROM regional_sales_dw;

CREATE VIEW IF NOT EXISTS v_sales_dw_hq_finance AS
SELECT sale_id, order_code, region_id, fiscal_quarter, device_category,
       channel_type, units_sold, revenue_cny, distributor_rebate_cost, margin_pct, updated_at
FROM regional_sales_dw;

-- ============================================================================
-- DATABASE-ENFORCED STORE-SCOPED SQL VIEWS (custom_furniture_enterprise)
-- Physically omit pii_vault_ref and enforce store_id boundaries inside SQLite3.
-- ============================================================================
CREATE VIEW IF NOT EXISTS v_archive_store_01 AS
SELECT archive_id, customer_id, store_id, advisor_id, designer_id, stage, vr_plan_version, sanitized_summary, updated_at
FROM customer_3d_archive WHERE store_id = 'STORE-01';

CREATE VIEW IF NOT EXISTS v_archive_store_02 AS
SELECT archive_id, customer_id, store_id, advisor_id, designer_id, stage, vr_plan_version, sanitized_summary, updated_at
FROM customer_3d_archive WHERE store_id = 'STORE-02';

CREATE VIEW IF NOT EXISTS v_archive_store_03 AS
SELECT archive_id, customer_id, store_id, advisor_id, designer_id, stage, vr_plan_version, sanitized_summary, updated_at
FROM customer_3d_archive WHERE store_id = 'STORE-03';

CREATE VIEW IF NOT EXISTS v_archive_store_04 AS
SELECT archive_id, customer_id, store_id, advisor_id, designer_id, stage, vr_plan_version, sanitized_summary, updated_at
FROM customer_3d_archive WHERE store_id = 'STORE-04';

CREATE VIEW IF NOT EXISTS v_archive_store_05 AS
SELECT archive_id, customer_id, store_id, advisor_id, designer_id, stage, vr_plan_version, sanitized_summary, updated_at
FROM customer_3d_archive WHERE store_id = 'STORE-05';

CREATE VIEW IF NOT EXISTS v_archive_store_06 AS
SELECT archive_id, customer_id, store_id, advisor_id, designer_id, stage, vr_plan_version, sanitized_summary, updated_at
FROM customer_3d_archive WHERE store_id = 'STORE-06';

CREATE VIEW IF NOT EXISTS v_archive_store_07 AS
SELECT archive_id, customer_id, store_id, advisor_id, designer_id, stage, vr_plan_version, sanitized_summary, updated_at
FROM customer_3d_archive WHERE store_id = 'STORE-07';

CREATE VIEW IF NOT EXISTS v_archive_store_08 AS
SELECT archive_id, customer_id, store_id, advisor_id, designer_id, stage, vr_plan_version, sanitized_summary, updated_at
FROM customer_3d_archive WHERE store_id = 'STORE-08';

CREATE VIEW IF NOT EXISTS v_archive_store_09 AS
SELECT archive_id, customer_id, store_id, advisor_id, designer_id, stage, vr_plan_version, sanitized_summary, updated_at
FROM customer_3d_archive WHERE store_id = 'STORE-09';

CREATE VIEW IF NOT EXISTS v_archive_store_10 AS
SELECT archive_id, customer_id, store_id, advisor_id, designer_id, stage, vr_plan_version, sanitized_summary, updated_at
FROM customer_3d_archive WHERE store_id = 'STORE-10';

-- Store-scoped after-sales ticket views
CREATE VIEW IF NOT EXISTS v_tickets_store_01 AS
SELECT ticket_id, ticket_code, customer_id, store_id, remote_video_triage_result, onsite_required, engineer_id, status, created_at
FROM after_sales_tickets WHERE store_id = 'STORE-01';

CREATE VIEW IF NOT EXISTS v_tickets_store_02 AS
SELECT ticket_id, ticket_code, customer_id, store_id, remote_video_triage_result, onsite_required, engineer_id, status, created_at
FROM after_sales_tickets WHERE store_id = 'STORE-02';

CREATE VIEW IF NOT EXISTS v_tickets_store_03 AS
SELECT ticket_id, ticket_code, customer_id, store_id, remote_video_triage_result, onsite_required, engineer_id, status, created_at
FROM after_sales_tickets WHERE store_id = 'STORE-03';

CREATE VIEW IF NOT EXISTS v_tickets_store_04 AS
SELECT ticket_id, ticket_code, customer_id, store_id, remote_video_triage_result, onsite_required, engineer_id, status, created_at
FROM after_sales_tickets WHERE store_id = 'STORE-04';

CREATE VIEW IF NOT EXISTS v_tickets_store_05 AS
SELECT ticket_id, ticket_code, customer_id, store_id, remote_video_triage_result, onsite_required, engineer_id, status, created_at
FROM after_sales_tickets WHERE store_id = 'STORE-05';

CREATE VIEW IF NOT EXISTS v_tickets_store_06 AS
SELECT ticket_id, ticket_code, customer_id, store_id, remote_video_triage_result, onsite_required, engineer_id, status, created_at
FROM after_sales_tickets WHERE store_id = 'STORE-06';

CREATE VIEW IF NOT EXISTS v_tickets_store_07 AS
SELECT ticket_id, ticket_code, customer_id, store_id, remote_video_triage_result, onsite_required, engineer_id, status, created_at
FROM after_sales_tickets WHERE store_id = 'STORE-07';

CREATE VIEW IF NOT EXISTS v_tickets_store_08 AS
SELECT ticket_id, ticket_code, customer_id, store_id, remote_video_triage_result, onsite_required, engineer_id, status, created_at
FROM after_sales_tickets WHERE store_id = 'STORE-08';

CREATE VIEW IF NOT EXISTS v_tickets_store_09 AS
SELECT ticket_id, ticket_code, customer_id, store_id, remote_video_triage_result, onsite_required, engineer_id, status, created_at
FROM after_sales_tickets WHERE store_id = 'STORE-09';

CREATE VIEW IF NOT EXISTS v_tickets_store_10 AS
SELECT ticket_id, ticket_code, customer_id, store_id, remote_video_triage_result, onsite_required, engineer_id, status, created_at
FROM after_sales_tickets WHERE store_id = 'STORE-10';

-- Pre-scoped relational handover dossier JOIN views (archive + after-sales tickets)
CREATE VIEW IF NOT EXISTS v_handover_dossier_store_01 AS
SELECT a.archive_id, a.customer_id, a.store_id, a.advisor_id, a.designer_id,
       a.stage, a.vr_plan_version, a.sanitized_summary,
       t.ticket_id, t.ticket_code, t.remote_video_triage_result,
       t.onsite_required, t.engineer_id, t.status AS ticket_status, t.created_at AS ticket_created_at
FROM customer_3d_archive a
LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id AND t.store_id = 'STORE-01'
WHERE a.store_id = 'STORE-01';

CREATE VIEW IF NOT EXISTS v_handover_dossier_store_02 AS
SELECT a.archive_id, a.customer_id, a.store_id, a.advisor_id, a.designer_id,
       a.stage, a.vr_plan_version, a.sanitized_summary,
       t.ticket_id, t.ticket_code, t.remote_video_triage_result,
       t.onsite_required, t.engineer_id, t.status AS ticket_status, t.created_at AS ticket_created_at
FROM customer_3d_archive a
LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id AND t.store_id = 'STORE-02'
WHERE a.store_id = 'STORE-02';

CREATE VIEW IF NOT EXISTS v_handover_dossier_store_03 AS
SELECT a.archive_id, a.customer_id, a.store_id, a.advisor_id, a.designer_id,
       a.stage, a.vr_plan_version, a.sanitized_summary,
       t.ticket_id, t.ticket_code, t.remote_video_triage_result,
       t.onsite_required, t.engineer_id, t.status AS ticket_status, t.created_at AS ticket_created_at
FROM customer_3d_archive a
LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id AND t.store_id = 'STORE-03'
WHERE a.store_id = 'STORE-03';

CREATE VIEW IF NOT EXISTS v_handover_dossier_store_04 AS
SELECT a.archive_id, a.customer_id, a.store_id, a.advisor_id, a.designer_id,
       a.stage, a.vr_plan_version, a.sanitized_summary,
       t.ticket_id, t.ticket_code, t.remote_video_triage_result,
       t.onsite_required, t.engineer_id, t.status AS ticket_status, t.created_at AS ticket_created_at
FROM customer_3d_archive a
LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id AND t.store_id = 'STORE-04'
WHERE a.store_id = 'STORE-04';

CREATE VIEW IF NOT EXISTS v_handover_dossier_store_05 AS
SELECT a.archive_id, a.customer_id, a.store_id, a.advisor_id, a.designer_id,
       a.stage, a.vr_plan_version, a.sanitized_summary,
       t.ticket_id, t.ticket_code, t.remote_video_triage_result,
       t.onsite_required, t.engineer_id, t.status AS ticket_status, t.created_at AS ticket_created_at
FROM customer_3d_archive a
LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id AND t.store_id = 'STORE-05'
WHERE a.store_id = 'STORE-05';

CREATE VIEW IF NOT EXISTS v_handover_dossier_store_06 AS
SELECT a.archive_id, a.customer_id, a.store_id, a.advisor_id, a.designer_id,
       a.stage, a.vr_plan_version, a.sanitized_summary,
       t.ticket_id, t.ticket_code, t.remote_video_triage_result,
       t.onsite_required, t.engineer_id, t.status AS ticket_status, t.created_at AS ticket_created_at
FROM customer_3d_archive a
LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id AND t.store_id = 'STORE-06'
WHERE a.store_id = 'STORE-06';

CREATE VIEW IF NOT EXISTS v_handover_dossier_store_07 AS
SELECT a.archive_id, a.customer_id, a.store_id, a.advisor_id, a.designer_id,
       a.stage, a.vr_plan_version, a.sanitized_summary,
       t.ticket_id, t.ticket_code, t.remote_video_triage_result,
       t.onsite_required, t.engineer_id, t.status AS ticket_status, t.created_at AS ticket_created_at
FROM customer_3d_archive a
LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id AND t.store_id = 'STORE-07'
WHERE a.store_id = 'STORE-07';

CREATE VIEW IF NOT EXISTS v_handover_dossier_store_08 AS
SELECT a.archive_id, a.customer_id, a.store_id, a.advisor_id, a.designer_id,
       a.stage, a.vr_plan_version, a.sanitized_summary,
       t.ticket_id, t.ticket_code, t.remote_video_triage_result,
       t.onsite_required, t.engineer_id, t.status AS ticket_status, t.created_at AS ticket_created_at
FROM customer_3d_archive a
LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id AND t.store_id = 'STORE-08'
WHERE a.store_id = 'STORE-08';

CREATE VIEW IF NOT EXISTS v_handover_dossier_store_09 AS
SELECT a.archive_id, a.customer_id, a.store_id, a.advisor_id, a.designer_id,
       a.stage, a.vr_plan_version, a.sanitized_summary,
       t.ticket_id, t.ticket_code, t.remote_video_triage_result,
       t.onsite_required, t.engineer_id, t.status AS ticket_status, t.created_at AS ticket_created_at
FROM customer_3d_archive a
LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id AND t.store_id = 'STORE-09'
WHERE a.store_id = 'STORE-09';

CREATE VIEW IF NOT EXISTS v_handover_dossier_store_10 AS
SELECT a.archive_id, a.customer_id, a.store_id, a.advisor_id, a.designer_id,
       a.stage, a.vr_plan_version, a.sanitized_summary,
       t.ticket_id, t.ticket_code, t.remote_video_triage_result,
       t.onsite_required, t.engineer_id, t.status AS ticket_status, t.created_at AS ticket_created_at
FROM customer_3d_archive a
LEFT JOIN after_sales_tickets t ON a.customer_id = t.customer_id AND t.store_id = 'STORE-10'
WHERE a.store_id = 'STORE-10';
