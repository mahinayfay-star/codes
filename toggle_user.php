<?php
/**
 * toggle_user.php  -  activate / deactivate an account
 *   C2 Admin only, enforced on the server. The "Current Account" label in the
 *      UI is not enough: this page also refuses to deactivate your own account
 *      and refuses to deactivate the last active administrator.
 *   C5 POST + CSRF token
 *   Extra B: audit trail
 */
require_once __DIR__ . "/auth.php";
requireRole(["Admin"]);

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
    header("Location: users.php");
    exit;
}

csrf_require();

$user_id = post_int("user_id", 1, 2147483647);
if ($user_id === null) {
    header("Location: users.php");
    exit;
}

$adminId = (int) $_SESSION["user"]["id"];

if ($user_id === $adminId) {
    security_log("ACCESS_DENIED", "Admin tried to change the status of their own account");
    header("Location: users.php");
    exit;
}

$stmt = $connections->prepare("SELECT username, role, status FROM users WHERE id = ?");
$stmt->bind_param("i", $user_id);
$stmt->execute();
$user = $stmt->get_result()->fetch_assoc();
$stmt->close();

if (!$user) {
    header("Location: users.php");
    exit;
}

$newStatus = ($user["status"] === "Active") ? "Inactive" : "Active";

// Never leave the system without an active administrator
if ($newStatus === "Inactive" && $user["role"] === "Admin") {
    $res = $connections->query("SELECT COUNT(*) AS c FROM users WHERE role = 'Admin' AND status = 'Active'");
    if ((int) $res->fetch_assoc()["c"] <= 1) {
        security_log("ACCESS_DENIED", "Blocked deactivation of the last active administrator");
        header("Location: users.php");
        exit;
    }
}

$update = $connections->prepare("UPDATE users SET status = ? WHERE id = ?");
$update->bind_param("si", $newStatus, $user_id);
$update->execute();
$update->close();

audit("USER_STATUS", "Account '{$user["username"]}' (#{$user_id}) changed from {$user["status"]} to {$newStatus}");

header("Location: users.php");
exit;
