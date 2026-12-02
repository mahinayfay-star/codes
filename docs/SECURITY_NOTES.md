# Security notes (use these for the report)

> Academic integrity: the requirement says you must understand every control you submit and cite AI assistance.
> Read each file listed below, run the tests yourself, and cite the AI tool you used.

## 1. Vulnerability register (original system)

| ID | Weakness found in the original code | Severity | Control |
|---|---|---|---|
| V-01 | No limit on failed logins (unlimited password guessing) - `login.php` | High | C1 |
| V-02 | Password rule was only "8+ characters"; demo account `admin`/`admin123` published in `database.sql` | High | C1 |
| V-03 | No CSRF token on any form; logout and the item "Delete" link were GET requests | High | C5 |
| V-04 | DB connection as MySQL `root` with an EMPTY password, hard-coded in `connection.php` | High | C6 |
| V-05 | `database.sql`, `FEFO_MIGRATION.sql`, `dashboard.php.bak` downloadable from the web root | High | C6 |
| V-06 | Session ID not renewed at login (session fixation) | Medium | C4 |
| V-07 | Session cookie without HttpOnly / SameSite; no idle timeout; logout did not expire the cookie | Medium | C4 |
| V-08 | Errors shown to visitors (file paths, `Fatal error`, DB connection text) | Medium | C7 |
| V-09 | Failed logins, denied access and CSRF attempts not logged; log had no IP address | Medium | C7 |
| V-10 | Server-side input validation missing (no length limits, category/date/role not checked, array input crashes the page) | Medium | C3 |
| V-11 | An Admin could deactivate their own / the last admin account with a crafted request (only hidden in the UI) | Medium | C2 |
| V-12 | `change_password.php` did not re-check that the account is still Active | Low | C2 |
| V-13 | No security headers (CSP, X-Frame-Options, nosniff...) | Medium | Extra A |
| V-14 | No encryption of sensitive data, no HTTPS enforcement | Medium | C6 |
| V-15 | Bugs: ` ```php ` text pasted into `inventory.php` and `stock_out.php`; `stock_in.php` contained the Add-Item form; `inventory_edit.php` / `inventory_delete.php` linked but missing; `FEFO_MIGRATION.sql` re-adds an existing column | Info | (fixed) |

Already good in the original (kept): bcrypt password hashing, prepared statements everywhere, `htmlspecialchars` on output, role check against the database on each request.

## 2. Control map (what was done and where)

| Control | Implementation | Files |
|---|---|---|
| **C1** Authentication | bcrypt cost 12; policy: 10-72 chars, upper+lower+digit+symbol, not the username, not a common password; lockout after 5 failures per username / 20 per IP for 15 min; same message for unknown user and wrong password; dummy hash keeps timing equal; hash upgraded if cost changes | `login.php`, `security.php`, `add_user.php`, `change_password.php`, table `login_attempts` |
| **C2** Access control | `requireRole()` on every page, role+status re-read from the DB each request, 403 + log on denial; self-deactivation and last-admin deactivation refused on the server; Viewer cannot reach add/stock pages even by URL | `auth.php`, `toggle_user.php`, all pages |
| **C3** Input / output | server-side validators, whitelists (category, role), integer ranges, real-date check, prepared statements, `e()` on all output, array input safe | `security.php`, `add_item.php`, `inventory_edit.php`, `stock_in.php`, `stock_out.php` |
| **C4** Sessions | `session_regenerate_id` at login; HttpOnly, SameSite=Strict, Secure (on HTTPS); strict mode; 15 min idle and 8 h absolute timeout; logout (POST+CSRF) destroys session and expires cookie | `bootstrap.php`, `login.php`, `logout.php` |
| **C5** CSRF | per-session random token in every POST form, `hash_equals`, Origin check, logout/delete/toggle converted from GET links to POST forms | `security.php` (`csrf_field`, `csrf_require`), all forms |
| **C6** Data protection | secrets in an env file outside the web root; least-privilege DB user (audit log INSERT-only); supplier field encrypted with libsodium (XSalsa20-Poly1305); optional HTTPS redirect + HSTS; `.htaccess` blocks sql/bak/env/log and include files | `config.php`, `connection.php`, `security.php`, `.htaccess`, `database/create_app_db_user.sql` |
| **C7** Errors and logging | `display_errors` off, global exception handler shows a generic page with a reference code, details to `logs/php_errors.log`; security events to `logs/security.log` and the `audit_logs` table | `bootstrap.php`, `security.php` |
| **Extra A** Security headers | CSP with per-request nonce (inline handlers moved to `app.js`), X-Frame-Options DENY, nosniff, Referrer-Policy, Permissions-Policy, no-store cache | `bootstrap.php`, `app.js` |
| **Extra B** Audit trail | who / what / when / IP for every create, edit (old -> new values), delete, stock movement, user and password change | `audit()` in `security.php` |

## 3. Test results - same script, original vs secured

Run on a test copy of both systems (PHP 8 built-in server with a SQLite stand-in for MySQL; see "Limits").

| ID | Control | Test | Before | After | Observed before |
|---|---|---|---|---|---|
| TC-01 | C3 | SQL injection string typed in the login form | PASS | PASS | HTTP 200, not logged in, no database error text |
| TC-02 | C2 | Open restricted pages by typing the URL without signing in | PASS | PASS | All 6 pages redirected to login.php |
| TC-03 | C2 | Staff/Viewer call admin or staff pages and actions directly (URL and crafted POST) | PASS | PASS | All 8 attempts answered with HTTP 403 |
| TC-04 | C5 | CSRF: add an item with a forged request (no token) | **FAIL** | PASS | Forged request: HTTP 302, item WAS saved; genuine request with token: saved |
| TC-05 | C2/C5 | Admin deactivates their own account through a crafted request | **FAIL** | PASS | Account was deactivated (next request: HTTP 302 -> login.php?msg=deactivated) |
| TC-06 | C1 | Create a user with the password "12345678" | **FAIL** | PASS | Account created with a weak password (redirected to the user list) |
| TC-07 | C4 | Session ID before and after login | **FAIL** | PASS | before=0h0p81m6..., after=0h0p81m6... (same ID: vulnerable to fixation) |
| TC-08 | C4 | Session cookie flags | **FAIL** | PASS | Set-Cookie flags: HttpOnly=NO, SameSite=NO, Secure=no (expected on plain http) |
| TC-09 | C4 | Reuse the old session cookie after logout | PASS | PASS | HTTP 302 -> login.php |
| TC-10 | C3 | Store <script> in an item name and reflect it in search | PASS | PASS | item list encoded (&lt;script&gt; seen); search term encoded |
| TC-11 | C7 | Send malformed input (array instead of text, bad id) to provoke an error | **FAIL** | PASS | Page exposes technical details (found 'Fatal error') |
| TC-12 | C7 | Audit log shows failed logins and denied access (events caused by TC-01 to TC-03) | **FAIL** | PASS | LOGIN_FAILED MISSING, ACCESS_DENIED MISSING |
| TC-13 | Extra A | Security response headers on the login page | **FAIL** | PASS | Missing: content-security-policy, x-frame-options, x-content-type-options, referrer-policy |
| TC-14 | C6 | Download database.sql, FEFO_MIGRATION.sql, dashboard.php.bak, .env by URL | **FAIL** | PASS | Downloadable: /database.sql, /FEFO_MIGRATION.sql, /dashboard.php.bak |
| TC-15 | C6 | Protected folders and include files (.htaccess) | n/a | n/a | skipped: server is '', .htaccess only works on Apache |
| TC-16 | C4 | Session unused for 22 seconds | **FAIL** | PASS | HTTP 200 (page still served: no idle timeout) |
| TC-17 | C1 | 8 wrong passwords for one account, then the CORRECT password | **FAIL** | PASS | Correct password accepted after 8 failures (no lockout); last message: "Invalid username or password." |

TC-15 (`.htaccess`) can only be checked on Apache: run it on your XAMPP. TC-01 (SQL injection), TC-10 (XSS) and the role checks already passed in the original: those were done correctly there, so they are listed as "kept", not "fixed".

## 4. Remaining risks / limitations (state these honestly in the report)

- CSP still allows inline `<style>` (`style-src 'unsafe-inline'`); scripts are nonce-only.
- Lockout by username lets an attacker lock a known account for 15 minutes (accepted trade-off against guessing).
- Password reset by email, MFA and self-registration are not implemented (accounts are created by an Admin).
- Over plain `http://localhost` cookies are not `Secure`; use HTTPS in any real deployment.
- No automatic backups (a good third extra control to add: scheduled `mysqldump` + a tested restore).
- The encryption key lives in the env file: whoever has both the file and the database can decrypt. Back the key up separately.
- Limits of my testing: no MySQL server was available, so the app was run against a SQLite stand-in for MySQL. The security logic is verified end to end, but run the test script on your XAMPP before submitting.
