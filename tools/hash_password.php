<?php
// Creates a bcrypt hash for a password (for manual SQL updates).   usage: php tools/hash_password.php
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require_once __DIR__ . '/../security.php';
echo "Password: ";
$pw = rtrim((string) fgets(STDIN), "\r\n");
$problem = password_policy_message($pw);
if ($problem !== '') { fwrite(STDERR, $problem . PHP_EOL); exit(1); }
echo hash_password($pw) . PHP_EOL;
