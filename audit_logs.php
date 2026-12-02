<?php
/**
 * audit_logs.php  -  C2: Admin only. Shows the audit trail / security events.
 * (The original loaded the whole table with no limit and included auth.php twice.)
 */
require_once __DIR__ . "/auth.php";
requireRole(["Admin"]);

$logs = $connections->query(
    "SELECT a.action, a.details, a.ip_address, a.created_at, u.username
     FROM audit_logs a
     LEFT JOIN users u ON u.id = a.user_id
     ORDER BY a.id DESC
     LIMIT 500"
);
$logRows = $logs ? $logs->fetch_all(MYSQLI_ASSOC) : [];
$perPage = 15;
$totalPages = max(1, (int) ceil(count($logRows) / $perPage));
$currentPage = max(1, min($totalPages, (int) ($_GET["page"] ?? 1)));
$pageRows = array_slice($logRows, ($currentPage - 1) * $perPage, $perPage);
?>
<!DOCTYPE html>
<html><head><meta charset="UTF-8"><title>USAT Clinic | Audit Logs</title><link rel="stylesheet" href="style.css"></head>
<body>
<?php include __DIR__ . "/nav.php"; ?>
<main class="container">
<h1>Audit Logs</h1><p class="muted">Record of important system activities and security events (latest 500).</p>
<section class="panel">
<table><tr><th>User</th><th>Action</th><th>Details</th><th>IP address</th><th>Date</th></tr>
<?php foreach ($pageRows as $r): ?>
<tr>
    <td><?= e($r["username"] ?? "System / unknown") ?></td>
    <td><span class="badge"><?= e($r["action"]) ?></span></td>
    <td><?= e($r["details"]) ?></td>
    <td><?= e($r["ip_address"] ?? "") ?></td>
    <td><?= e($r["created_at"]) ?></td>
</tr>
<?php endforeach; ?>
</table>
<?php if ($totalPages > 1): ?>
<nav class="pagination" aria-label="Audit log pages">
<span class="pagination-info">Page <?= $currentPage ?> of <?= $totalPages ?></span><div class="pagination-controls">
<?php if ($currentPage > 1): ?><a href="?page=<?= $currentPage - 1 ?>">Previous</a><?php endif; ?>
<?php for ($p=max(1,$currentPage-2); $p<=min($totalPages,$currentPage+2); $p++): ?><a class="<?= $p===$currentPage?'active':'' ?>" href="?page=<?= $p ?>" <?= $p===$currentPage?'aria-current="page"':'' ?>><?= $p ?></a><?php endfor; ?>
<?php if ($currentPage < $totalPages): ?><a href="?page=<?= $currentPage + 1 ?>">Next</a><?php endif; ?>
</div></nav><?php endif; ?>
</section>
</main></body></html>
