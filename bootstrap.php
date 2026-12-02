<?php
/**
 * bootstrap.php  -  loaded FIRST by every page (directly or through auth.php).
 *
 *   C7  generic error pages + error log, nothing technical shown to visitors
 *   C6  optional HTTPS enforcement
 *   C4  hardened session (cookie flags, idle timeout, strict mode)
 *   Extra control A: security headers (CSP with nonce, X-Frame-Options, HSTS ...)
 */
if (defined('APP_BOOTSTRAPPED')) {
    return;
}
define('APP_BOOTSTRAPPED', true);

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/security.php';

date_default_timezone_set((string) cfg('APP_TIMEZONE', 'Asia/Manila'));

define('SESSION_IDLE_TIMEOUT', cfg_int('SESSION_IDLE_TIMEOUT', 900));        // 15 min of inactivity
define('SESSION_ABSOLUTE_TIMEOUT', cfg_int('SESSION_ABSOLUTE_TIMEOUT', 28800)); // 8 hours maximum

/* ------------------------------------------------------------------ */
/* C7  Error handling: log the details, show the visitor nothing       */
/* ------------------------------------------------------------------ */
define('LOG_DIR', rtrim((string) cfg('LOG_DIR', __DIR__ . DIRECTORY_SEPARATOR . 'logs'), '/\\'));
if (!is_dir(LOG_DIR)) {
    @mkdir(LOG_DIR, 0750, true);
}

ini_set('display_errors', '0');
ini_set('display_startup_errors', '0');
ini_set('html_errors', '0');
ini_set('log_errors', '1');
ini_set('error_log', LOG_DIR . DIRECTORY_SEPARATOR . 'php_errors.log');
error_reporting(E_ALL);

ob_start();   // lets us throw away half-rendered output if something fails

set_exception_handler(function (Throwable $e) {
    $ref = bin2hex(random_bytes(4));
    error_log(sprintf('[ref %s] %s: %s in %s:%d', $ref, get_class($e), $e->getMessage(), $e->getFile(), $e->getLine()));
    while (ob_get_level() > 0) {
        ob_end_clean();
    }
    if (!headers_sent()) {
        http_response_code(500);
    }
    render_error_page(
        'Something went wrong',
        'The request could not be completed. Please try again. If the problem continues, contact the administrator and quote the reference below.',
        $ref
    );
    exit;
});

register_shutdown_function(function () {
    $err = error_get_last();
    if ($err && in_array($err['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR], true)) {
        $ref = bin2hex(random_bytes(4));
        error_log(sprintf('[ref %s] FATAL: %s in %s:%d', $ref, $err['message'], $err['file'], $err['line']));
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
        if (!headers_sent()) {
            http_response_code(500);
        }
        render_error_page('Something went wrong', 'The request could not be completed. Please try again later.', $ref);
    }
});

/* ------------------------------------------------------------------ */
/* HTTPS                                                               */
/* ------------------------------------------------------------------ */
function is_https(): bool
{
    if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
        return true;
    }
    return cfg_bool('TRUST_PROXY') && (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
}

if (PHP_SAPI !== 'cli' && cfg_bool('FORCE_HTTPS') && !is_https()) {
    $host = (string) ($_SERVER['HTTP_HOST'] ?? '');
    if (preg_match('/^[A-Za-z0-9.-]+(:\d+)?$/', $host)) {
        header('Location: https://' . $host . ($_SERVER['REQUEST_URI'] ?? '/'), true, 301);
    } else {
        http_response_code(400);
    }
    exit;
}

/* ------------------------------------------------------------------ */
/* Extra control A: security headers                                   */
/* ------------------------------------------------------------------ */
function csp_nonce(): string
{
    static $nonce = null;
    if ($nonce === null) {
        $nonce = base64_encode(random_bytes(16));
    }
    return $nonce;
}

function send_security_headers(): void
{
    if (headers_sent()) {
        return;
    }
    $nonce = csp_nonce();

    header_remove('X-Powered-By');
    header(
        "Content-Security-Policy: default-src 'self'; "
        . "script-src 'self' 'nonce-{$nonce}'; "
        . "style-src 'self' 'unsafe-inline'; "
        . "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        . "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    );
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: same-origin');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()');
    header('Cross-Origin-Opener-Policy: same-origin');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    if (is_https()) {
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    }
}
send_security_headers();

/* ------------------------------------------------------------------ */
/* C4  Session management                                              */
/* ------------------------------------------------------------------ */
function destroy_session(): void
{
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', [
            'expires'  => time() - 42000,
            'path'     => $p['path'],
            'domain'   => $p['domain'],
            'secure'   => $p['secure'],
            'httponly' => $p['httponly'],
            'samesite' => $p['samesite'] ?: 'Strict',
        ]);
    }
    if (session_status() === PHP_SESSION_ACTIVE) {
        session_destroy();
    }
}

function start_secure_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) {
        return;
    }

    ini_set('session.use_strict_mode', '1');     // refuse session IDs the server did not create
    ini_set('session.use_only_cookies', '1');    // never accept the ID from the URL
    ini_set('session.use_trans_sid', '0');
    ini_set('session.gc_maxlifetime', (string) SESSION_ABSOLUTE_TIMEOUT);

    session_name('CLINICSESSID');
    session_set_cookie_params([
        'lifetime' => 0,                         // browser-session cookie
        'path'     => '/',
        'secure'   => is_https(),                // only sent over HTTPS when HTTPS is used
        'httponly' => true,                      // not readable by JavaScript
        'samesite' => 'Strict',                  // not sent on cross-site requests
    ]);
    session_start();
}

start_secure_session();

// Database is needed from here on (timeout logging, login, audit trail).
require_once __DIR__ . '/connection.php';

if (isset($_SESSION['user'])) {
    $now  = time();
    $idle = $now - (int) ($_SESSION['last_activity'] ?? $now);
    $age  = $now - (int) ($_SESSION['created_at'] ?? $now);

    if ($idle > SESSION_IDLE_TIMEOUT || $age > SESSION_ABSOLUTE_TIMEOUT) {
        $uid = (int) ($_SESSION['user']['id'] ?? 0);
        security_log('SESSION_TIMEOUT', $idle > SESSION_IDLE_TIMEOUT ? 'Session ended after inactivity' : 'Session reached maximum lifetime', $uid ?: null);
        destroy_session();
        header('Location: login.php?msg=timeout');
        exit;
    }
    $_SESSION['last_activity'] = $now;
}
