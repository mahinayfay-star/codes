-- ============================================================================
--  USAT Clinic Inventory - SECURED database (fresh install)
--  Import in phpMyAdmin (or: mysql -u root -p < database_secure.sql)
--
--  Changes compared with the original database.sql
--    * login_attempts table ............. failed-login limiting          (C1)
--    * audit_logs.ip_address ............ who/what/when/FROM WHERE       (C7, extra control)
--    * stock_in.supplier is TEXT ........ holds the encrypted supplier   (C6)
--    * demo passwords are policy-compliant and DIFFERENT from "admin123"
--
--  DEMO DATA ONLY. These accounts exist so that every role can be tested.
--  Do not use them on a real system.
--
--      admin    / Adm1n#Clinic2026      (Admin)
--      staff1   / St@ff#Clinic2026      (Staff)
--      viewer1  / V1ewer#Clinic2026     (Viewer)
-- ============================================================================

CREATE DATABASE IF NOT EXISTS clinic_inve_secure CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE clinic_inve_secure;

CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL UNIQUE,
    password VARCHAR(255) NOT NULL,                       -- bcrypt hash, never the password
    role ENUM('Admin','Staff','Viewer') NOT NULL DEFAULT 'Staff',
    status ENUM('Active','Inactive') NOT NULL DEFAULT 'Active',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE inventory (
    id INT AUTO_INCREMENT PRIMARY KEY,
    item_name VARCHAR(150) NOT NULL,
    category VARCHAR(80) NOT NULL,
    unit VARCHAR(50) NOT NULL,
    quantity INT NOT NULL DEFAULT 0,
    reorder_level INT NOT NULL DEFAULT 10,
    expiration_date DATE NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE stock_in (
    id INT AUTO_INCREMENT PRIMARY KEY,
    item_id INT NOT NULL,
    quantity INT NOT NULL,
    supplier TEXT NULL,                                   -- stored ENCRYPTED ("v1:" + base64)
    user_id INT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (item_id) REFERENCES inventory(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE RESTRICT
);

CREATE TABLE stock_out (
    id INT AUTO_INCREMENT PRIMARY KEY,
    item_id INT NOT NULL,
    quantity INT NOT NULL,
    purpose VARCHAR(255) NOT NULL,
    user_id INT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (item_id) REFERENCES inventory(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE RESTRICT
);

CREATE TABLE audit_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    action VARCHAR(50) NOT NULL,
    details TEXT,
    ip_address VARCHAR(45) NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

-- Failed login attempts (used for lockout). Rows older than a day are purged automatically.
CREATE TABLE login_attempts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(50) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    attempted_at DATETIME NOT NULL,
    INDEX idx_login_user (username, attempted_at),
    INDEX idx_login_ip (ip_address, attempted_at)
);

-- ---------------------------------------------------------------------------
-- Demo accounts (bcrypt, cost 12)
-- ---------------------------------------------------------------------------
INSERT INTO users (username, password, role, status) VALUES
('admin',   '$2y$12$eQHGJjnoeHAa3CfVS19RaufUzR4lgQjO1oqIYPs0hJKarh4eomTOW', 'Admin',  'Active'),
('staff1',  '$2y$12$B4AhSd7u1BcrDXrC6hXZ7eO4tEssl/PSeeYPuTM/w6cILsdjLTw9m', 'Staff',  'Active'),
('viewer1', '$2y$12$jUhlvhswMVERnBNpzSAmCe1wscW3dnof.wA/JKoRNW53AETBkU3Q6', 'Viewer', 'Active');

INSERT INTO inventory (item_name, category, unit, quantity, reorder_level, expiration_date) VALUES
('Paracetamol 500mg', 'Medicine',       'tablet', 100, 20, '2027-05-10'),
('Alcohol 70%',       'Medical Supply', 'bottle',  50, 10, '2028-01-15'),
('Surgical Gloves',   'Medical Supply', 'box',     20,  5, '2029-03-20'),
('Cotton Balls',      'Medical Supply', 'pack',     8, 10, '2028-08-01'),
('Vitamin C',         'Medicine',       'bottle',  30, 10, '2027-02-10');
