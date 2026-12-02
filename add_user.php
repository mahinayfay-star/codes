<?php
/**
 * add_user.php  -  create an account (Admin only)
 *   C1 password policy + bcrypt hashing     C2 Admin only
 *   C3 username/role validation             C5 CSRF token
 */
require_once __DIR__ . "/auth.php";
requireRole(["Admin"]);

$message = "";
$messageType = "";
$oldUsername = "";
$oldRole = "Staff";

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    csrf_require();

    $username = post_str("username");
    $password = post_raw("password");
    $confirm  = post_raw("confirm_password");
    $role     = post_str("role");
    $oldUsername = $username;
    $oldRole = $role;

    if ($username === "" || $password === "" || $confirm === "") {
        $message = "Please fill in all fields.";
    } elseif (!valid_username($username)) {
        $message = "Username must be 3 to 30 characters: letters, numbers, dot, dash or underscore.";
    } elseif ($password !== $confirm) {
        $message = "Passwords do not match.";
    } elseif (($policy = password_policy_message($password, $username)) !== "") {
        $message = $policy;
    } elseif (!in_array($role, USER_ROLES, true)) {
        $message = "Invalid role selected.";
    } else {
        $check = $connections->prepare("SELECT id FROM users WHERE username = ?");
        $check->bind_param("s", $username);
        $check->execute();
        $exists = $check->get_result()->fetch_assoc();
        $check->close();

        if ($exists) {
            $message = "Username already exists.";
        } else {
            try {
                $hashedPassword = hash_password($password);
                $stmt = $connections->prepare("INSERT INTO users (username, password, role, status) VALUES (?, ?, ?, 'Active')");
                $stmt->bind_param("sss", $username, $hashedPassword, $role);
                $stmt->execute();
                $newUserId = (int) $stmt->insert_id;
                $stmt->close();

                audit("USER_CREATE", "Created user account '{$username}' (#{$newUserId}) with role {$role}");
                header("Location: users.php");
                exit;
            } catch (mysqli_sql_exception $e) {
                if ((int) $e->getCode() === 1062) {      // duplicate key (two admins at once)
                    $message = "Username already exists.";
                } else {
                    throw $e;
                }
            }
        }
    }
    $messageType = "error";
}
?>
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>Add User - USAT Clinic</title>
<link rel="stylesheet" href="style.css">
<style>
.user-page{max-width:520px;margin:45px auto}.user-card{background:#fff;padding:32px;border-radius:16px;box-shadow:0 10px 30px rgba(0,0,0,.1);border:1px solid #e5e7eb}.user-card h2{margin-top:0;color:#123b6d}.user-card label{display:block;margin:15px 0 7px;font-weight:600;color:#344054}.user-card input,.user-card select{width:100%;box-sizing:border-box;padding:12px 14px;border:1px solid #d0d5dd;border-radius:9px}.create-account-btn{display:block;width:100%;height:48px;margin-top:20px;padding:0 20px;background:linear-gradient(135deg,#0d6efd,#004aad);color:#fff;border:0;border-radius:10px;font-size:16px;font-weight:700;cursor:pointer}.create-account-btn:hover{background:linear-gradient(135deg,#004aad,#003580);box-shadow:0 8px 20px rgba(0,74,173,.25);transform:translateY(-1px)}.message{padding:12px 15px;border-radius:8px;margin-bottom:18px;font-size:14px;font-weight:600}.message.error{background:#fff1f1;color:#a61e1e;border:1px solid #f0b5b5}
</style>
</head>
<body>
<?php require_once __DIR__ . "/nav.php"; ?>
<div class="user-page"><div class="user-card">
<h2>Create User Account</h2><p class="muted">Add a new staff, faculty/viewer, or administrator account.</p>
<?php if ($message): ?><div class="message <?= htmlspecialchars($messageType) ?>"><?= htmlspecialchars($message) ?></div><?php endif; ?>
<form method="POST">
<?= csrf_field() ?>
<label>Username</label><input type="text" name="username" maxlength="30" pattern="[A-Za-z0-9._-]{3,30}" autocomplete="off" value="<?= e($oldUsername) ?>" required>
<label>Role</label><select name="role" required><?php foreach (["Staff", "Viewer", "Admin"] as $r): ?><option value="<?= e($r) ?>"<?= $oldRole === $r ? " selected" : "" ?>><?= e($r) ?></option><?php endforeach; ?></select>
<label>Password</label><input type="password" name="password" minlength="10" maxlength="72" autocomplete="new-password" required>
<p class="muted" style="font-size:12px;margin:6px 0 0">At least 10 characters with upper and lower case letters, a number and a symbol.</p>
<label>Confirm Password</label><input type="password" name="confirm_password" minlength="10" maxlength="72" autocomplete="new-password" required>
<button type="submit" class="create-account-btn">Create Account</button>
</form>
<div class="actions" style="margin-top:15px"><a class="btn" href="users.php">Back to User Management</a></div>
</div></div>
</body></html>
