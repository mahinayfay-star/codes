<?php
/**
 * connection.php  -  database connection
 *
 * C6: credentials come from the environment file (see config.php), never from
 *     the source code. The app should use a LIMITED database account
 *     (database/create_app_db_user.sql), not "root".
 * C7: if the connection fails the visitor sees a generic message; the real
 *     reason is written to the server log only.
 */
require_once __DIR__ . '/config.php';

// Make mysqli throw exceptions on errors on every PHP version
// (handled by the global exception handler in bootstrap.php).
mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

try {
    $connections = new mysqli(
        (string) cfg('DB_HOST', 'localhost'),
        (string) cfg('DB_USER', ''),
        (string) cfg('DB_PASS', ''),
        (string) cfg('DB_NAME', 'clinic_inve_secure')
    );
    $connections->set_charset('utf8mb4');
} catch (mysqli_sql_exception $e) {
    error_log('Database connection failed: ' . $e->getMessage());
    if (!headers_sent()) {
        http_response_code(503);
        header('Content-Type: text/html; charset=UTF-8');
    }
    echo '<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Service unavailable</title></head>'
       . '<body style="font-family:Arial,sans-serif;text-align:center;padding-top:80px">'
       . '<h1>Service temporarily unavailable</h1><p>Please try again later.</p></body></html>';
    exit;
}
