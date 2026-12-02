-- ============================================================================
--  Upgrade an EXISTING clinic_inventory database (made with the original
--  database.sql) to the secured schema. Back up first!  Run ONCE.
--  (A brand-new install should use database_secure.sql instead.)
-- ============================================================================
USE clinic_inventory;

-- C7 / audit trail: record the IP address of every event
ALTER TABLE audit_logs ADD COLUMN ip_address VARCHAR(45) NULL AFTER details;

-- C6: the supplier is now stored encrypted (longer than the plain text)
ALTER TABLE stock_in MODIFY supplier TEXT NULL;

-- C1: failed-login counters for account lockout
CREATE TABLE IF NOT EXISTS login_attempts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    attempted_at DATETIME NOT NULL,
    INDEX idx_login_user (username, attempted_at),
    INDEX idx_login_ip (ip_address, attempted_at)
);

-- IMPORTANT: the original demo account was admin / admin123.
-- Replace its password with a policy-compliant one. Generate the hash with:
--     php tools/hash_password.php
-- then run (paste your own hash):
--     UPDATE users SET password = '<paste hash here>' WHERE username = 'admin';

-- NOTE: FEFO_MIGRATION.sql from the original project tries to add the column
-- "expiration_date", which already exists in database.sql, so it fails with
-- "Duplicate column name". It is not part of the secured version.
-- Existing plain-text suppliers can be encrypted with:  php tools/encrypt_existing_suppliers.php
