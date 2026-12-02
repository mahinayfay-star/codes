-- ============================================================================
--  C6 Data protection / least privilege
--
--  The original app connected as MySQL "root" with an EMPTY password: anyone who
--  found a SQL-injection hole (or the source code) would own the whole server.
--
--  Create a dedicated account that can only do what the application needs.
--  1) Replace CHANGE_ME_TO_A_LONG_RANDOM_PASSWORD (use the same value for DB_PASS in your .env)
--  2) Run this script once as root, AFTER importing database_secure.sql
-- ============================================================================

CREATE USER IF NOT EXISTS 'clinic_app'@'localhost' IDENTIFIED BY 'Adm1n#Clinic2026';

-- users: accounts are deactivated, never deleted
GRANT SELECT, INSERT, UPDATE         ON clinic_inve_secure.users          TO 'clinic_app'@'localhost';
-- inventory: records can be added, edited and deleted
GRANT SELECT, INSERT, UPDATE, DELETE ON clinic_inve_secure.inventory      TO 'clinic_app'@'localhost';
-- stock history is append-only (rows removed only by the ON DELETE CASCADE of the item)
GRANT SELECT, INSERT                 ON clinic_inve_secure.stock_in       TO 'clinic_app'@'localhost';
GRANT SELECT, INSERT                 ON clinic_inve_secure.stock_out      TO 'clinic_app'@'localhost';
-- the audit trail cannot be edited or erased through the application
GRANT SELECT, INSERT                 ON clinic_inve_secure.audit_logs     TO 'clinic_app'@'localhost';
-- lockout counters
GRANT SELECT, INSERT, DELETE         ON clinic_inve_secure.login_attempts TO 'clinic_app'@'localhost';

FLUSH PRIVILEGES;

-- No DROP, ALTER, CREATE, GRANT or FILE privileges are given to the application.
