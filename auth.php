<?php
/**
 * auth.php  -  C2 Authorization and Access Control
 *
 * Every protected page includes this file and then calls requireRole([...]).
 * All checks happen on the SERVER, on every request, using the database as
 * the source of truth (not just what the session says).
 */

// Starts the hardened session, security headers, error handling and database.
require_once __DIR__ . "/bootstrap.php";

// 1) Not signed in -> login page (and record the attempt)
if (!isset($_SESSION["user"]["id"])) {
    security_log("ACCESS_DENIED", "Unauthenticated request to " . basename($_SERVER["SCRIPT_NAME"] ?? ""), null);
    header("Location: login.php");
    exit;
}

if (!function_exists("requireRole")) {

    function requireRole($allowedRoles)
    {
        global $connections;

        // Check the account status in the database on every page load
        $stmt = $connections->prepare("SELECT role, status FROM users WHERE id = ?");
        $stmt->bind_param("i", $_SESSION["user"]["id"]);
        $stmt->execute();
        $current = $stmt->get_result()->fetch_assoc();
        $stmt->close();

        // Deactivated or deleted account: log out right away
        if (!$current || $current["status"] !== "Active") {
            security_log("ACCESS_DENIED", "Deactivated or deleted account tried to use an open session");
            destroy_session();
            header("Location: login.php?msg=deactivated");
            exit;
        }

        // Keep the role in the session in sync with the database
        $_SESSION["user"]["role"] = $current["role"];

        $userRole = $_SESSION["user"]["role"] ?? "";

        if (!in_array($userRole, $allowedRoles, true)) {

            security_log(
                "ACCESS_DENIED",
                "Role '{$userRole}' tried to open " . basename($_SERVER["SCRIPT_NAME"] ?? "")
            );

            http_response_code(403);

            ?>
            <!DOCTYPE html>
            <html lang="en">
            <head>

                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">

                <title>Access Denied | USAT Clinic</title>

                <style>

                    * {
                        box-sizing: border-box;
                    }

                    body {
                        margin: 0;
                        min-height: 100vh;

                        display: flex;
                        justify-content: center;
                        align-items: center;

                        font-family: Arial, sans-serif;

                        background: linear-gradient(
                            135deg,
                            #eaf4ff,
                            #b9d9ff
                        );
                    }

                    .access-card {
                        width: 430px;
                        max-width: 90%;

                        background: #ffffff;

                        padding: 45px 35px;

                        text-align: center;

                        border-radius: 18px;

                        box-shadow:
                            0 15px 40px rgba(0, 0, 0, 0.15);
                    }

                    .denied-icon {
                        width: 80px;
                        height: 80px;

                        margin: 0 auto 20px;

                        display: flex;
                        align-items: center;
                        justify-content: center;

                        border-radius: 50%;

                        background: #e8f2ff;

                        color: #0756a5;

                        font-size: 42px;
                        font-weight: bold;
                    }

                    h1 {
                        margin: 0 0 12px;

                        color: #12395b;

                        font-size: 28px;
                    }

                    p {
                        margin: 0 auto 20px;

                        max-width: 320px;

                        color: #6b7785;

                        font-size: 15px;

                        line-height: 1.6;
                    }

                    .role {
                        display: inline-block;

                        padding: 8px 16px;

                        margin-bottom: 25px;

                        background: #eaf3ff;

                        color: #0756a5;

                        border-radius: 20px;

                        font-size: 13px;

                        font-weight: bold;
                    }

                    .dashboard-btn {
                        display: inline-block;

                        padding: 12px 25px;

                        background: #0756a5;

                        color: white;

                        text-decoration: none;

                        border-radius: 8px;

                        font-weight: bold;

                        transition: 0.2s;
                    }

                    .dashboard-btn:hover {
                        background: #003d7a;
                    }

                    .system-name {
                        margin-top: 25px;

                        color: #9aa5b1;

                        font-size: 12px;
                    }

                </style>

            </head>

            <body>

                <div class="access-card">

                    <div class="denied-icon">
                        !
                    </div>

                    <h1>
                        Access Denied
                    </h1>

                    <p>
                        You do not have permission to access this page.
                        Please contact the system administrator if you need access.
                    </p>

                    <div class="role">
                        Current Role:
                        <?php echo e($userRole); ?>
                    </div>

                    <br>

                    <a
                        href="dashboard.php"
                        class="dashboard-btn"
                    >
                        Back to Dashboard
                    </a>

                    <div class="system-name">
                        USAT Clinic Inventory Management System
                    </div>

                </div>

            </body>
            </html>

            <?php

            exit;
        }
    }
}

?>