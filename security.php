<?php
/**
 * security.php  -  reusable security helpers used by every page.
 *
 *   Output encoding ........ e()                                   (C3)
 *   Input validation ....... post_str(), post_int(), valid_*()     (C3)
 *   Password policy ........ password_policy_errors()              (C1)
 *   Login throttling ....... login_lock_status(), login_record_failure()  (C1)
 *   CSRF protection ........ csrf_field(), csrf_require()          (C5)
 *   Encryption at rest ..... encrypt_field(), decrypt_field()      (C6)
 *   Logging ................ security_log(), audit()               (C7, extra)
 */

/* ------------------------------------------------------------------ */
/* Settings                                                            */
/* ------------------------------------------------------------------ */
const ITEM_CATEGORIES      = ['Medicine', 'Medical Supply', 'Equipment', 'Other'];
const USER_ROLES           = ['Admin', 'Staff', 'Viewer'];

const PASSWORD_MIN_LENGTH  = 10;
const PASSWORD_MAX_LENGTH  = 72;      // bcrypt only uses the first 72 bytes
const BCRYPT_COST          = 12;

const LOGIN_MAX_FAILURES   = 5;       // failed attempts per username ...
const LOGIN_WINDOW_SECONDS = 900;     // ... inside this window (15 min) => locked
const LOGIN_IP_MAX_FAILURES = 20;     // failed attempts from one IP address

// Valid bcrypt hash of a random string. Used so that a login attempt for an
// unknown username takes as long as one for a real username (no timing leak).
const DUMMY_PASSWORD_HASH  = '$2y$12$h11tPseA6B7Oh.o/yCLK1egY4JExVT8DXYhYzpT/gbk2q0GNEFKcW';

/* ------------------------------------------------------------------ */
/* Output encoding (C3 - XSS)                                          */
/* ------------------------------------------------------------------ */
function e($value): string
{
    return htmlspecialchars((string) ($value ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/* ------------------------------------------------------------------ */
/* Input handling and validation (C3) - always done on the SERVER      */
/* ------------------------------------------------------------------ */

/** Trimmed string from $_POST. Arrays or missing values become ''. */
function post_str(string $key): string
{
    $v = $_POST[$key] ?? '';
    return is_string($v) ? trim($v) : '';
}

/** Raw (untrimmed) string from $_POST - for passwords. */
function post_raw(string $key): string
{
    $v = $_POST[$key] ?? '';
    return is_string($v) ? $v : '';
}

/** Integer from $_POST within [min,max], or null when missing/invalid. */
function post_int(string $key, int $min, int $max): ?int
{
    $v = $_POST[$key] ?? null;
    if (!is_string($v) || !preg_match('/^\d{1,10}$/', trim($v))) {
        return null;
    }
    $i = (int) trim($v);
    return ($i >= $min && $i <= $max) ? $i : null;
}

/** Integer from $_GET (used for ?id=). */
function get_int(string $key, int $min = 1, int $max = 2147483647): ?int
{
    $v = $_GET[$key] ?? null;
    if (!is_string($v) || !preg_match('/^\d{1,10}$/', $v)) {
        return null;
    }
    $i = (int) $v;
    return ($i >= $min && $i <= $max) ? $i : null;
}

function valid_text(string $v, int $min, int $max): bool
{
    $len = mb_strlen($v, 'UTF-8');
    return $len >= $min && $len <= $max && !preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $v);
}

function valid_username(string $v): bool
{
    return (bool) preg_match('/^[A-Za-z0-9._-]{3,30}$/', $v);
}

/** Real calendar date in YYYY-MM-DD, between the years 2000 and 2100. */
function valid_date(string $v): bool
{
    $d = DateTime::createFromFormat('!Y-m-d', $v);
    return $d !== false
        && $d->format('Y-m-d') === $v
        && (int) $d->format('Y') >= 2000
        && (int) $d->format('Y') <= 2100;
}

/* ------------------------------------------------------------------ */
/* Password policy (C1)                                                */
/* ------------------------------------------------------------------ */
function password_policy_errors(string $password, string $username = ''): array
{
    $errors = [];

    if (strlen($password) < PASSWORD_MIN_LENGTH) {
        $errors[] = 'at least ' . PASSWORD_MIN_LENGTH . ' characters long';
    }
    if (strlen($password) > PASSWORD_MAX_LENGTH) {
        $errors[] = 'no more than ' . PASSWORD_MAX_LENGTH . ' characters long';
    }
    if (!preg_match('/[a-z]/', $password)) {
        $errors[] = 'at least one lowercase letter';
    }
    if (!preg_match('/[A-Z]/', $password)) {
        $errors[] = 'at least one uppercase letter';
    }
    if (!preg_match('/\d/', $password)) {
        $errors[] = 'at least one number';
    }
    if (!preg_match('/[^A-Za-z0-9]/', $password)) {
        $errors[] = 'at least one symbol (e.g. ! @ # $ %)';
    }
    if ($username !== '' && mb_strlen($username) >= 3
        && stripos($password, $username) !== false) {
        $errors[] = 'must not contain your username';
    }

    // Reject well-known passwords such as "Password123!" or "Admin@123"
    $normalised = strtolower(preg_replace('/[^A-Za-z0-9]/', '', $password));
    $common = ['password', 'passw0rd', 'qwerty', 'qwertyuiop', 'letmein', 'welcome',
               'admin', 'administrator', 'clinic', 'usat', 'iloveyou', 'abc123',
               'monkey', 'dragon', 'football', 'login', 'changeme', 'default'];
    foreach ($common as $word) {
        if (preg_match('/^' . preg_quote($word, '/') . '\d*$/', $normalised)) {
            $errors[] = 'must not be a commonly used password';
            break;
        }
    }

    return $errors;
}

/** Human readable message, or '' when the password is acceptable. */
function password_policy_message(string $password, string $username = ''): string
{
    $errors = password_policy_errors($password, $username);
    return $errors ? 'Password must be ' . implode(', ', $errors) . '.' : '';
}

function hash_password(string $password): string
{
    return password_hash($password, PASSWORD_BCRYPT, ['cost' => BCRYPT_COST]);
}

/* ------------------------------------------------------------------ */
/* Request helpers                                                     */
/* ------------------------------------------------------------------ */
function client_ip(): string
{
    // REMOTE_ADDR is the only value a visitor cannot forge.
    return substr((string) ($_SERVER['REMOTE_ADDR'] ?? 'cli'), 0, 45);
}

function db()
{
    global $connections;
    return $connections;
}

/* ------------------------------------------------------------------ */
/* Login throttling (C1)                                               */
/* ------------------------------------------------------------------ */
function login_normalise_username(string $username): string
{
    return mb_strtolower(mb_substr($username, 0, 50, 'UTF-8'), 'UTF-8');
}

/**
 * @return array [bool $locked, int $secondsLeft]
 * Counts failed attempts for the username AND for the IP address, so that
 * guessing many passwords for one account or many accounts from one
 * computer are both slowed down. The same message is shown whether or not
 * the username exists (no account enumeration).
 */
function login_lock_status(string $username, string $ip): array
{
    $since = date('Y-m-d H:i:s', time() - LOGIN_WINDOW_SECONDS);
    $name  = login_normalise_username($username);
    $locked = 0;

    $stmt = db()->prepare(
        'SELECT COUNT(*) AS c, MAX(attempted_at) AS last_at
         FROM login_attempts WHERE username = ? AND attempted_at >= ?'
    );
    $stmt->bind_param('ss', $name, $since);
    $stmt->execute();
    $row = $stmt->get_result()->fetch_assoc();
    $stmt->close();
    if ((int) $row['c'] >= LOGIN_MAX_FAILURES && $row['last_at']) {
        $locked = max($locked, strtotime($row['last_at']) + LOGIN_WINDOW_SECONDS - time());
    }

    $stmt = db()->prepare(
        'SELECT COUNT(*) AS c, MAX(attempted_at) AS last_at
         FROM login_attempts WHERE ip_address = ? AND attempted_at >= ?'
    );
    $stmt->bind_param('ss', $ip, $since);
    $stmt->execute();
    $row = $stmt->get_result()->fetch_assoc();
    $stmt->close();
    if ((int) $row['c'] >= LOGIN_IP_MAX_FAILURES && $row['last_at']) {
        $locked = max($locked, strtotime($row['last_at']) + LOGIN_WINDOW_SECONDS - time());
    }

    return [$locked > 0, max(0, (int) $locked)];
}

function login_record_failure(string $username, string $ip): void
{
    $name = login_normalise_username($username);
    $now  = date('Y-m-d H:i:s');

    $stmt = db()->prepare('INSERT INTO login_attempts (username, ip_address, attempted_at) VALUES (?, ?, ?)');
    $stmt->bind_param('sss', $name, $ip, $now);
    $stmt->execute();
    $stmt->close();

    // housekeeping: forget attempts older than one day
    $old = date('Y-m-d H:i:s', time() - 86400);
    $stmt = db()->prepare('DELETE FROM login_attempts WHERE attempted_at < ?');
    $stmt->bind_param('s', $old);
    $stmt->execute();
    $stmt->close();
}

function login_clear_failures(string $username): void
{
    $name = login_normalise_username($username);
    $stmt = db()->prepare('DELETE FROM login_attempts WHERE username = ?');
    $stmt->bind_param('s', $name);
    $stmt->execute();
    $stmt->close();
}

/* ------------------------------------------------------------------ */
/* CSRF protection (C5)                                                */
/* ------------------------------------------------------------------ */
function csrf_token(): string
{
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf'];
}

/** Hidden input to place inside every <form method="POST">. */
function csrf_field(): string
{
    return '<input type="hidden" name="csrf_token" value="' . e(csrf_token()) . '">';
}

function csrf_is_valid(): bool
{
    $sent = $_POST['csrf_token'] ?? '';
    if (!is_string($sent) || empty($_SESSION['csrf']) || !hash_equals($_SESSION['csrf'], $sent)) {
        return false;
    }

    // Defence in depth: if the browser says where the request came from,
    // it must be this site.
    $origin = $_SERVER['HTTP_ORIGIN'] ?? '';
    if ($origin !== '') {
        $originHost = parse_url($origin, PHP_URL_HOST);
        $originPort = parse_url($origin, PHP_URL_PORT);
        $origin     = $originHost . ($originPort ? ':' . $originPort : '');
        $host       = strtolower((string) ($_SERVER['HTTP_HOST'] ?? ''));
        if ($originHost === null || strtolower($origin) !== $host) {
            return false;
        }
    }
    return true;
}

/** Call at the top of every POST handler. Stops the request if the token is wrong. */
function csrf_require(): void
{
    if (!csrf_is_valid()) {
        security_log('CSRF_BLOCKED', 'Rejected POST with missing/invalid CSRF token: ' . basename($_SERVER['SCRIPT_NAME'] ?? ''));
        http_response_code(403);
        render_error_page(
            'Request blocked',
            'Your request could not be verified. Please go back, refresh the page and try again.'
        );
        exit;
    }
}

/* ------------------------------------------------------------------ */
/* Encryption at rest (C6) - libsodium secretbox (XSalsa20-Poly1305)   */
/* ------------------------------------------------------------------ */
function enc_key(): string
{
    $key = base64_decode((string) cfg('APP_ENC_KEY', ''), true);
    if ($key === false || strlen($key) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
        throw new RuntimeException('APP_ENC_KEY is missing or invalid (run: php tools/generate_key.php)');
    }
    return $key;
}

function encrypt_field(string $plain): string
{
    if ($plain === '') {
        return '';
    }
    $nonce  = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    $cipher = sodium_crypto_secretbox($plain, $nonce, enc_key());
    return 'v1:' . base64_encode($nonce . $cipher);
}

function decrypt_field(?string $stored): string
{
    if ($stored === null || $stored === '') {
        return '';
    }
    if (strpos($stored, 'v1:') !== 0) {
        return $stored;               // old, not-yet-encrypted row
    }
    $raw = base64_decode(substr($stored, 3), true);
    if ($raw === false || strlen($raw) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
        return '[unreadable]';
    }
    $nonce  = substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    $cipher = substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    $plain  = sodium_crypto_secretbox_open($cipher, $nonce, enc_key());
    return $plain === false ? '[unreadable]' : $plain;
}

/* ------------------------------------------------------------------ */
/* Logging (C7 + audit trail)                                          */
/* ------------------------------------------------------------------ */

/** Writes one row to the audit_logs table (who, what, when, from where). */
function audit(string $action, string $details = '', ?int $userId = null): void
{
    $uid     = $userId ?? (isset($_SESSION['user']['id']) ? (int) $_SESSION['user']['id'] : null);
    $details = mb_substr($details, 0, 1000, 'UTF-8');
    $ip      = client_ip();

    $stmt = db()->prepare('INSERT INTO audit_logs (user_id, action, details, ip_address) VALUES (?, ?, ?, ?)');
    $stmt->bind_param('isss', $uid, $action, $details, $ip);
    $stmt->execute();
    $stmt->close();
}

/**
 * Security event: written to logs/security.log (one JSON object per line)
 * AND to the audit_logs table. Never throws - logging must not break the app.
 */
function security_log(string $event, string $details = '', ?int $userId = null): void
{
    $uid     = $userId ?? (isset($_SESSION['user']['id']) ? (int) $_SESSION['user']['id'] : null);
    $details = mb_substr($details, 0, 1000, 'UTF-8');

    $line = json_encode([
        'time'    => date('c'),
        'event'   => $event,
        'user_id' => $uid,
        'ip'      => client_ip(),
        'details' => $details,
    ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

    if (defined('LOG_DIR')) {
        @file_put_contents(LOG_DIR . '/security.log', $line . PHP_EOL, FILE_APPEND | LOCK_EX);
    }

    try {
        audit($event, $details, $uid);
    } catch (Throwable $e) {
        error_log('security_log: could not write to audit_logs: ' . $e->getMessage());
    }
}

/* ------------------------------------------------------------------ */
/* Generic error page (C7)                                             */
/* ------------------------------------------------------------------ */
function render_error_page(string $title, string $message, ?string $reference = null): void
{
    if (!headers_sent()) {
        header('Content-Type: text/html; charset=UTF-8');
    }
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">'
       . '<meta name="viewport" content="width=device-width, initial-scale=1.0">'
       . '<title>' . e($title) . ' | USAT Clinic</title></head>'
       . '<body style="font-family:Arial,sans-serif;background:#eaf4ff;display:flex;'
       . 'align-items:center;justify-content:center;min-height:100vh;margin:0">'
       . '<div style="background:#fff;padding:40px 35px;border-radius:16px;max-width:420px;'
       . 'text-align:center;box-shadow:0 15px 40px rgba(0,0,0,.15)">'
       . '<h1 style="color:#12395b;margin-top:0">' . e($title) . '</h1>'
       . '<p style="color:#6b7785;line-height:1.6">' . e($message) . '</p>'
       . ($reference ? '<p style="color:#9aa5b1;font-size:12px">Reference: ' . e($reference) . '</p>' : '')
       . '<a href="dashboard.php" style="display:inline-block;margin-top:10px;padding:11px 24px;'
       . 'background:#0756a5;color:#fff;text-decoration:none;border-radius:8px;font-weight:bold">'
       . 'Back to Dashboard</a></div></body></html>';
}
