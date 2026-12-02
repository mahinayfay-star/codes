<?php
/**
 * logout.php  -  C4: logout fully ends the session
 * POST-only with a CSRF token, so another website cannot log a user out
 * by embedding a link or image.
 */
require_once __DIR__ . "/bootstrap.php";

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
    header("Location: " . (isset($_SESSION["user"]["id"]) ? "dashboard.php" : "login.php"));
    exit;
}

csrf_require();

if (isset($_SESSION["user"]["id"])) {
    security_log("LOGOUT", "User signed out", (int) $_SESSION["user"]["id"]);
}

destroy_session();      // clears session data, expires the cookie, destroys the server-side session
header("Location: login.php");
exit;
