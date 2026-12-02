<?php
// One-time job for databases created BEFORE the secured version:
// encrypts supplier names that are still stored as plain text.   usage: php tools/encrypt_existing_suppliers.php
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require_once __DIR__ . '/../config.php';
require_once __DIR__ . '/../security.php';
require_once __DIR__ . '/../connection.php';

$rows = $connections->query("SELECT id, supplier FROM stock_in WHERE supplier IS NOT NULL AND supplier <> '' AND supplier NOT LIKE 'v1:%'");
$update = $connections->prepare("UPDATE stock_in SET supplier = ? WHERE id = ?");
$n = 0;
while ($r = $rows->fetch_assoc()) {
    $enc = encrypt_field($r['supplier']);
    $id = (int) $r['id'];
    $update->bind_param('si', $enc, $id);
    $update->execute();
    $n++;
}
echo "Encrypted {$n} supplier value(s)." . PHP_EOL;
