# USAT Clinic Inventory - secured version

PHP + MySQL (XAMPP). This is the original system with the security controls from the
IT Security Management requirement added. The original is untouched in your own copy.

## 1. Install (XAMPP)

1. Copy this folder to `C:\xampp\htdocs\clinic_inventory`.
2. Start Apache and MySQL. In phpMyAdmin import `database/database_secure.sql`
   (existing database instead? back it up, then run `database/migrate_to_secure.sql`).
3. **Create the limited DB account**: edit the password in `database/create_app_db_user.sql`, run it in phpMyAdmin (SQL tab).
4. **Create the settings file**: copy `.env.example` to `C:\xampp\htdocs\clinic_inventory.env`
   (one folder ABOVE the app - outside the web root) and fill it in:
   - `DB_USER=clinic_app`, `DB_PASS=` the password from step 3
   - `APP_ENC_KEY=` run `php tools/generate_key.php` (XAMPP: `C:\xampp\php\php.exe tools\generate_key.php`) and paste the line
5. Open `http://localhost/clinic_inventory/`.

Check that `extension=sodium` (and `curl` for the test script) are enabled in `C:\xampp\php\php.ini` (both are by default).

## 2. Demo accounts (demo data only - never use on a real system)

| Role | Username | Password |
|---|---|---|
| Admin | admin | Adm1n#Clinic2026 |
| Staff | staff1 | St@ff#Clinic2026 |
| Viewer | viewer1 | V1ewer#Clinic2026 |

## 3. HTTPS (C6)
XAMPP already ships a self-signed certificate: browse to `https://localhost/clinic_inventory/`.
When it works, set `FORCE_HTTPS=true` in your env file: the app then redirects http->https,
sends HSTS and marks the session cookie `Secure`.

## 4. Run the security tests (before / after evidence)
```
php tools/security_tests.php --base=http://localhost/clinic_inventory ^
  --admin="admin:Adm1n#Clinic2026" --staff="staff1:St@ff#Clinic2026" --viewer="viewer1:V1ewer#Clinic2026" ^
  --idle-wait=20 --json=after.json
```
For `--idle-wait` set `SESSION_IDLE_TIMEOUT=10` in the env file first, then set it back to 900.
Run the same command against your ORIGINAL copy (its own URL and accounts) for the "before" column.
The script only tests localhost, creates a few `tc_*` users and `TC-*` items (delete them afterwards), and
can lock an account for 15 minutes: `DELETE FROM login_attempts;` resets it.
Also test manually: **TC-15** (blocked folders, needs Apache), HTTPS, and the encrypted supplier column in phpMyAdmin (`stock_in.supplier` starts with `v1:`).

## 5. Where things are
`bootstrap.php` (errors, headers, session) | `security.php` (CSRF, validation, password policy, lockout, encryption, logging) |
`config.php` (settings/secrets loader) | `auth.php` (roles) | `logs/security.log` (security events) | `docs/SECURITY_NOTES.md`
