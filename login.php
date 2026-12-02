<?php
/**
 * login.php
 *   C1 secure authentication (bcrypt verify, failed-login limiting, no user enumeration)
 *   C4 session ID regenerated on login
 *   C5 CSRF token on the login form
 *   C7 generic error messages + security log of every failed login
 */
require_once __DIR__ . "/bootstrap.php";

if (isset($_SESSION["user"]["id"])) {
    header("Location: dashboard.php");
    exit;
}

$error = "";
$info  = "";

switch ($_GET["msg"] ?? "") {
    case "timeout":
        $info = "Your session expired. Please sign in again.";
        break;
    case "deactivated":
        $error = "This account has been deactivated. Please contact the administrator.";
        break;
}
if (isset($_GET["password_changed"])) {
    $info = "Your password was changed. Please sign in with your new password.";
}

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    csrf_require();                                   // C5

    $username = post_str("username");
    $password = post_raw("password");
    $ip       = client_ip();

    // Over-long input is never a real login; treat it as a failed attempt.
    $inputOk = valid_text($username, 1, 50) && $password !== "" && strlen($password) <= 1024;

    [$locked, $secondsLeft] = login_lock_status($username, $ip);          // C1

    if ($locked) {
        $minutes = max(1, (int) ceil($secondsLeft / 60));
        $error = "Too many failed login attempts. Please try again in {$minutes} minute(s).";
        security_log("LOGIN_LOCKED", "Blocked login attempt for '" . mb_substr($username, 0, 50) . "' (account/IP locked)");

    } else {

        $user = null;
        if ($inputOk) {
            $stmt = $connections->prepare(
                "SELECT id, username, password, role, status FROM users WHERE username = ?"
            );
            $stmt->bind_param("s", $username);
            $stmt->execute();
            $user = $stmt->get_result()->fetch_assoc();
            $stmt->close();
        }

        // Always run password_verify (against a dummy hash if the user does not
        // exist) so the response time does not reveal whether the username exists.
        $passwordOk = password_verify($password, $user["password"] ?? DUMMY_PASSWORD_HASH) && $user;

        if ($passwordOk && $user["status"] === "Active") {

            // C4: new session ID after authentication (prevents session fixation)
            session_regenerate_id(true);
            $_SESSION = [];
            $_SESSION["user"] = [
                "id"       => (int) $user["id"],
                "username" => $user["username"],
                "role"     => $user["role"],
            ];
            $_SESSION["created_at"]    = time();
            $_SESSION["last_activity"] = time();
            $_SESSION["csrf"]          = bin2hex(random_bytes(32));

            login_clear_failures($username);

            // Upgrade the stored hash if the cost factor was raised
            if (password_needs_rehash($user["password"], PASSWORD_BCRYPT, ["cost" => BCRYPT_COST])) {
                $newHash = hash_password($password);
                $up = $connections->prepare("UPDATE users SET password = ? WHERE id = ?");
                $up->bind_param("si", $newHash, $user["id"]);
                $up->execute();
                $up->close();
            }

            security_log("LOGIN_SUCCESS", "User signed in", (int) $user["id"]);
            header("Location: dashboard.php");
            exit;
        }

        if ($passwordOk) {
            // Correct password but the account is switched off.
            security_log("LOGIN_FAILED", "Deactivated account tried to sign in: '" . mb_substr($username, 0, 50) . "'", (int) $user["id"]);
            $error = "This account has been deactivated. Please contact the administrator.";

        } else {
            login_record_failure($username, $ip);
            security_log(
                "LOGIN_FAILED",
                "Failed login for username '" . mb_substr($username, 0, 50) . "'",
                $user ? (int) $user["id"] : null
            );

            [$nowLocked, $secondsLeft] = login_lock_status($username, $ip);
            if ($nowLocked) {
                $minutes = max(1, (int) ceil($secondsLeft / 60));
                $error = "Too many failed login attempts. Please try again in {$minutes} minute(s).";
                security_log("LOGIN_LOCKED", "Lockout started for '" . mb_substr($username, 0, 50) . "'");
            } else {
                // Same message for "no such user" and "wrong password"
                $error = "Invalid username or password.";
            }
        }
    }
}
?>
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>USAT Clinic | Inventory Management System</title>
<link rel="stylesheet" href="style.css">
</head>
<body class="login-body">
<header class="login-header">
    <div class="login-brand">
        <img src="usat_logo.png" alt="USAT Logo">
        <div>
            <div class="login-brand-title">USAT Clinic</div>
            <div class="login-brand-sub">Inventory Management System</div>
        </div>
    </div>
    <div class="login-tagline">Healthy Students &nbsp;•&nbsp; Stronger Tomorrow</div>
</header>

<main class="login-hero">
    <section class="hero-copy">
        <img src="usat_logo.png" alt="USAT Logo" class="hero-logo">
        <h1>USAT Clinic</h1>
        <h2>Inventory Management System</h2>
        <div class="hero-line"></div>
        <p>Safe. Organized. Always Ready.</p>
    </section>

    <section class="login-box">
        <img src="usat_logo.png" alt="USAT Logo" class="login-logo">
        <h2>Welcome Back</h2>
        <p class="muted">Sign in to your USAT Clinic account</p>
        <?php if ($error): ?><div class="alert danger"><?= e($error) ?></div><?php endif; ?>
        <?php if ($info): ?><div class="alert"><?= e($info) ?></div><?php endif; ?>
        <form method="POST" autocomplete="on">
            <?= csrf_field() ?>
            <label>Username</label>
            <input type="text" name="username" placeholder="Username" maxlength="50" autocomplete="username" required autofocus>
            <label>Password</label>
            <input type="password" name="password" placeholder="Password" maxlength="1024" autocomplete="current-password" required>
            <button class="btn primary full" type="submit">↪ &nbsp; Login</button>
        </form>
    </section>
</main>

<section class="login-features">
    <div><strong>▣ &nbsp; Track Inventory</strong><span>Monitor supplies and medicines.</span></div>
    <div><strong>▤ &nbsp; Manage Stock</strong><span>Keep accurate stock-in and stock-out records.</span></div>
    <div><strong>✓ &nbsp; Ensure Safety</strong><span>Prevent shortages and expiration.</span></div>
    <div><strong>♙ &nbsp; For a Healthier USAT</strong><span>Supporting students, faculty and staff.</span></div>
</section>

<footer class="login-footer">
    <span>© 2026 USAT COLLEGE &nbsp;|&nbsp; USAT Clinic Inventory Management System</span>
    <span>Sagay City, Philippines</span>
</footer>
</body>
</html>
