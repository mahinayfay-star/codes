<?php
require_once __DIR__ . "/bootstrap.php";
header("Location: " . (isset($_SESSION["user"]["id"]) ? "dashboard.php" : "login.php"));
exit;
