-- =====================================================================
-- Dealer Management Portal (DMP) - MySQL 8.0 / MariaDB Schema
-- Includes relational auth/security tables, hash-chained audit logs,
-- AI threat intelligence tables, documents store, and DMP Views.
-- =====================================================================

CREATE DATABASE IF NOT EXISTS dmp_portal
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE dmp_portal;

-- 1. Users (credentials hashed with scrypt + unique per-user salt)
CREATE TABLE IF NOT EXISTS users (
  id              VARCHAR(64)  NOT NULL,
  username        VARCHAR(80)  NOT NULL,
  name            VARCHAR(160) NOT NULL DEFAULT '',
  role            VARCHAR(80)  NOT NULL DEFAULT 'DSE',
  dept            VARCHAR(120) NOT NULL DEFAULT '',
  branch          VARCHAR(120) NOT NULL DEFAULT '',
  parent_id       VARCHAR(64)  NOT NULL DEFAULT '',
  fa_id           VARCHAR(64)  NOT NULL DEFAULT '',
  gm              VARCHAR(160) NOT NULL DEFAULT '',
  utype           VARCHAR(64)  NOT NULL DEFAULT '',
  phone           VARCHAR(40)  NOT NULL DEFAULT '',
  email           VARCHAR(160) NOT NULL DEFAULT '',
  password_hash   TEXT         NOT NULL,
  password_algo   VARCHAR(32)  NOT NULL DEFAULT 'scrypt',
  must_change_pw  TINYINT(1)   NOT NULL DEFAULT 1,
  active          TINYINT(1)   NOT NULL DEFAULT 1,
  pw_changed_at   DATETIME     NULL,
  failed_attempts INT          NOT NULL DEFAULT 0,
  locked_until    DATETIME     NULL,
  last_login_at   DATETIME     NULL,
  last_login_ip   VARCHAR(64)  NULL,
  created_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_users_username (username),
  KEY idx_users_role (role),
  KEY idx_users_active (active)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. Password History (prevents reusing recent passwords)
CREATE TABLE IF NOT EXISTS password_history (
  id            BIGINT       NOT NULL AUTO_INCREMENT,
  user_id       VARCHAR(64)  NOT NULL,
  password_hash TEXT         NOT NULL,
  created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_pwhist_user (user_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Server-side Sessions (only SHA-256 hash of session token is stored)
CREATE TABLE IF NOT EXISTS sessions (
  token_hash    CHAR(64)     NOT NULL,
  user_id       VARCHAR(64)  NOT NULL,
  username      VARCHAR(80)  NOT NULL,
  role          VARCHAR(80)  NOT NULL,
  csrf_token    CHAR(64)     NOT NULL,
  ip_address    VARCHAR(64)  NOT NULL DEFAULT '',
  user_agent    VARCHAR(512) NOT NULL DEFAULT '',
  device_fp     CHAR(64)     NOT NULL DEFAULT '',
  risk_score    INT          NOT NULL DEFAULT 0,
  created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expires_at    DATETIME     NOT NULL,
  revoked       TINYINT(1)   NOT NULL DEFAULT 0,
  revoked_reason VARCHAR(255) NULL,
  PRIMARY KEY (token_hash),
  KEY idx_sessions_user (user_id, revoked),
  KEY idx_sessions_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. Login Attempts (brute-force & credential stuffing tracking)
CREATE TABLE IF NOT EXISTS login_attempts (
  id          BIGINT       NOT NULL AUTO_INCREMENT,
  username    VARCHAR(80)  NOT NULL DEFAULT '',
  ip_address  VARCHAR(64)  NOT NULL DEFAULT '',
  user_agent  VARCHAR(512) NOT NULL DEFAULT '',
  success     TINYINT(1)   NOT NULL DEFAULT 0,
  risk_score  INT          NOT NULL DEFAULT 0,
  reason      VARCHAR(255) NOT NULL DEFAULT '',
  created_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_login_user_time (username, created_at),
  KEY idx_login_ip_time (ip_address, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. Tamper-Evident Hash-Chained Audit Trail
CREATE TABLE IF NOT EXISTS audit_logs (
  seq_id      BIGINT       NOT NULL AUTO_INCREMENT,
  id          VARCHAR(64)  NOT NULL,
  ts_ms       BIGINT       NOT NULL,
  event_time  VARCHAR(40)  NOT NULL,
  username    VARCHAR(80)  NOT NULL DEFAULT '',
  role        VARCHAR(80)  NOT NULL DEFAULT '',
  action      VARCHAR(160) NOT NULL DEFAULT '',
  detail      TEXT         NULL,
  ip_address  VARCHAR(64)  NOT NULL DEFAULT '',
  prev_hash   CHAR(64)     NOT NULL,
  entry_hash  CHAR(64)     NOT NULL,
  created_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (seq_id),
  UNIQUE KEY uq_audit_id (id),
  KEY idx_audit_ts (ts_ms),
  KEY idx_audit_user (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 6. AI Security Events & Anomaly Log
CREATE TABLE IF NOT EXISTS security_events (
  id           BIGINT       NOT NULL AUTO_INCREMENT,
  severity     ENUM('LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'LOW',
  risk_score   INT          NOT NULL DEFAULT 0,
  category     VARCHAR(80)  NOT NULL,
  action_taken VARCHAR(64)  NOT NULL DEFAULT 'LOGGED',
  username     VARCHAR(80)  NOT NULL DEFAULT '',
  ip_address   VARCHAR(64)  NOT NULL DEFAULT '',
  method       VARCHAR(16)  NOT NULL DEFAULT '',
  path         VARCHAR(255) NOT NULL DEFAULT '',
  reasons      JSON         NULL,
  ai_summary   TEXT         NULL,
  blocked      TINYINT(1)   NOT NULL DEFAULT 0,
  resolved     TINYINT(1)   NOT NULL DEFAULT 0,
  created_at   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_sec_sev_time (severity, created_at),
  KEY idx_sec_ip_time (ip_address, created_at),
  KEY idx_sec_user_time (username, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 7. Behavioral Profiles (UEBA baseline learned per user)
CREATE TABLE IF NOT EXISTS user_behavior_profiles (
  username          VARCHAR(80) NOT NULL,
  known_fps         JSON        NULL,
  hour_histogram    JSON        NULL,
  avg_actions_hour  DOUBLE      NOT NULL DEFAULT 0,
  sample_count      INT         NOT NULL DEFAULT 0,
  last_ip           VARCHAR(64) NOT NULL DEFAULT '',
  last_seen_at      DATETIME    NULL,
  updated_at        DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 8. Dynamic IP Blocklist (auto-managed by AI Security Engine + Admin)
CREATE TABLE IF NOT EXISTS ip_blocklist (
  ip_address  VARCHAR(64)  NOT NULL,
  reason      VARCHAR(255) NOT NULL DEFAULT '',
  source      VARCHAR(32)  NOT NULL DEFAULT 'AI_AUTO',
  expires_at  DATETIME     NULL,
  created_by  VARCHAR(80)  NOT NULL DEFAULT 'system',
  created_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (ip_address),
  KEY idx_ipblock_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 9. Core DMP Records Store (supports soft-delete + optimistic concurrency + versions)
CREATE TABLE IF NOT EXISTS dmp_records (
  collection  VARCHAR(64)  NOT NULL,
  doc_id      VARCHAR(128) NOT NULL,
  data        JSON         NOT NULL,
  version     INT          NOT NULL DEFAULT 1,
  is_deleted  TINYINT(1)   NOT NULL DEFAULT 0,
  deleted_at  DATETIME     NULL,
  deleted_by  VARCHAR(80)  NULL,
  created_by  VARCHAR(80)  NOT NULL DEFAULT '',
  updated_by  VARCHAR(80)  NOT NULL DEFAULT '',
  created_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (collection, doc_id),
  KEY idx_records_collection (collection, is_deleted, updated_at),
  KEY idx_records_deleted (is_deleted, deleted_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 9b. Global Sync State (tracks version per collection for ultra-fast multi-user sync)
CREATE TABLE IF NOT EXISTS sync_state (
  id         INT    NOT NULL,
  version    BIGINT NOT NULL DEFAULT 1,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO sync_state (id, version) VALUES (1, 1);

-- 10. Password Reset Requests (Admin-approved workflow)
CREATE TABLE IF NOT EXISTS password_resets (
  id          VARCHAR(64)  NOT NULL,
  username    VARCHAR(80)  NOT NULL,
  contact     VARCHAR(160) NOT NULL DEFAULT '',
  note        VARCHAR(255) NOT NULL DEFAULT '',
  ip_address  VARCHAR(64)  NOT NULL DEFAULT '',
  status      ENUM('PENDING','RESOLVED','DISMISSED') NOT NULL DEFAULT 'PENDING',
  resolved_by VARCHAR(80)  NULL,
  resolved_at DATETIME     NULL,
  created_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_pwreset_status (status, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 11. Booking PDF Documents (validated server-side with magic bytes)
CREATE TABLE IF NOT EXISTS documents (
  id           VARCHAR(192) NOT NULL,
  booking_id   VARCHAR(128) NOT NULL,
  doc_type     VARCHAR(80)  NOT NULL,
  file_name    VARCHAR(255) NOT NULL,
  mime_type    VARCHAR(80)  NOT NULL DEFAULT 'application/pdf',
  size_bytes   INT          NOT NULL,
  sha256_hash  CHAR(64)     NOT NULL,
  content      LONGBLOB     NOT NULL,
  uploaded_by  VARCHAR(80)  NOT NULL DEFAULT '',
  created_at   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_docs_booking (booking_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- =====================================================================
-- Convenient SQL Views for browsing DMP data cleanly in MySQL Workbench
-- =====================================================================

CREATE OR REPLACE VIEW v_vehicles AS
SELECT
  doc_id AS id,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.vid')) AS vid,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.chassis')) AS chassis_no,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.engine')) AS engine_no,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.lob')) AS lob,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.line')) AS product_line,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.model')) AS model,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.status')) AS physical_status,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.pdi')) AS pdi_status,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.bookingId')) AS booking_id,
  updated_by,
  updated_at
FROM dmp_records
WHERE collection = 'dmp_veh' AND is_deleted = 0;

CREATE OR REPLACE VIEW v_bookings AS
SELECT
  doc_id AS id,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.bookingId')) AS booking_no,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.bdate')) AS booking_date,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.custName')) AS customer_name,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.phone')) AS phone,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.chassis')) AS chassis_no,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.line')) AS product_line,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.amount')) AS amount,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.payType')) AS payment_type,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.branchLoc')) AS branch,
  updated_by,
  updated_at
FROM dmp_records
WHERE collection = 'dmp_book' AND is_deleted = 0;

CREATE OR REPLACE VIEW v_quotations AS
SELECT
  doc_id AS id,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.qno')) AS quotation_no,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.qdate')) AS quotation_date,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.custName')) AS customer_name,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.phone')) AS phone,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.model')) AS model,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.variant')) AS variant,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.price')) AS ex_showroom_price,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.branch')) AS branch,
  updated_by,
  updated_at
FROM dmp_records
WHERE collection = 'dmp_quote' AND is_deleted = 0;

CREATE OR REPLACE VIEW v_gate_passes AS
SELECT
  doc_id AS id,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.no')) AS gate_pass_no,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.key')) AS chassis_no,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.reg')) AS reg_no,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.driver')) AS driver,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.purpose')) AS purpose,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.out')) AS outward_time,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.inAt')) AS inward_time,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.loc')) AS location,
  updated_by,
  updated_at
FROM dmp_records
WHERE collection = 'dmp_gpass' AND is_deleted = 0;

CREATE OR REPLACE VIEW v_branches AS
SELECT
  doc_id AS id,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.brNo')) AS branch_no,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.name')) AS branch_name,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.address')) AS address,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.dealer')) AS dealer_name,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.dmobile')) AS dealer_mobile,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.demail')) AS dealer_email,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.cin')) AS cin,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.bname')) AS beneficiary_name,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.bank')) AS bank_name,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.acno')) AS account_no,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.ifsc')) AS ifsc,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.gst')) AS gst_no,
  updated_by,
  updated_at
FROM dmp_records
WHERE collection = 'dmp_branch' AND is_deleted = 0;

CREATE OR REPLACE VIEW v_models AS
SELECT
  doc_id AS id,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.mid')) AS model_id,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.name')) AS model_name,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.vtype')) AS vehicle_type,
  updated_by,
  updated_at
FROM dmp_records
WHERE collection = 'dmp_models' AND is_deleted = 0;

CREATE OR REPLACE VIEW v_variants AS
SELECT
  doc_id AS id,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.vrid')) AS variant_id,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.model')) AS model,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.variant')) AS variant,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.price')) AS ex_showroom_price,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.insurance')) AS insurance,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.regn')) AS regn,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.effDate')) AS effective_date,
  updated_by,
  updated_at
FROM dmp_records
WHERE collection = 'dmp_variants' AND is_deleted = 0;

CREATE OR REPLACE VIEW v_owned_vehicles AS
SELECT
  doc_id AS id,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.oid')) AS own_id,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.chassis')) AS chassis_no,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.regNo')) AS reg_no,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.model')) AS model,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.owner')) AS owner_name,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.insUpto')) AS insurance_upto,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.fitUpto')) AS fitness_upto,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.pucUpto')) AS puc_upto,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.permitUpto')) AS permit_upto,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.odo')) AS odometer,
  updated_by,
  updated_at
FROM dmp_records
WHERE collection = 'dmp_own' AND is_deleted = 0;

CREATE OR REPLACE VIEW v_fuel_refills AS
SELECT
  doc_id AS id,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.reqId')) AS request_id,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.rdate')) AS request_date,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.vno')) AS vehicle_no,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.model')) AS model,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.driver')) AS driver_name,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.fuel')) AS fuel_type,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.qty')) AS qty,
  updated_by,
  updated_at
FROM dmp_records
WHERE collection = 'dmp_fuel' AND is_deleted = 0;

CREATE OR REPLACE VIEW v_leave_requests AS
SELECT
  doc_id AS id,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.no')) AS leave_no,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.date')) AS request_date,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.type')) AS leave_type,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.name')) AS requester_name,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.from')) AS from_date,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.to')) AS to_date,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.dur')) AS days,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.reason')) AS reason,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.g')) AS final_status,
  updated_by,
  updated_at
FROM dmp_records
WHERE collection = 'dmp_leave' AND is_deleted = 0;

CREATE OR REPLACE VIEW v_intimations AS
SELECT
  doc_id AS id,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.no')) AS intimation_no,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.date')) AS request_date,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.name')) AS requester_name,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.from')) AS start_time,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.to')) AS end_time,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.dur')) AS duration,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.reason')) AS purpose,
  JSON_UNQUOTE(JSON_EXTRACT(data, '$.g')) AS final_status,
  updated_by,
  updated_at
FROM dmp_records
WHERE collection = 'dmp_intim' AND is_deleted = 0;
