<?php
require_once __DIR__ . "/auth.php";
requireRole(["Admin", "Staff", "Viewer"]);




$role = $_SESSION["user"]["role"] ?? "";
$isAdmin = ($role === "Admin");


$totalItems = 0;
$totalQty = 0;
$lowStock = 0;
$expiring = 0;

$lowItems = false;
$expiringItems = false;
$recent = false;

$dbError = "";


$result = $connections->query(
    "SELECT COUNT(*) AS c FROM inventory"
);

if ($result) {
    $totalItems = (int) $result->fetch_assoc()["c"];
} else {
    $dbError = "Unable to load total items.";
}


$result = $connections->query(
    "SELECT COALESCE(SUM(quantity), 0) AS c FROM inventory"
);

if ($result) {
    $totalQty = (int) $result->fetch_assoc()["c"];
} else {
    $dbError = "Unable to load total stock.";
}


$result = $connections->query("
    SELECT COUNT(*) AS c
    FROM inventory
    WHERE quantity <= reorder_level
");

if ($result) {
    $lowStock = (int) $result->fetch_assoc()["c"];
} else {
    $dbError = "Unable to load low-stock count.";
}

$result = $connections->query("
    SELECT COUNT(*) AS c
    FROM inventory
    WHERE expiration_date IS NOT NULL
      AND expiration_date >= CURDATE()
      AND expiration_date <= DATE_ADD(
          CURDATE(),
          INTERVAL 30 DAY
      )
");

if ($result) {
    $expiring = (int) $result->fetch_assoc()["c"];
} else {
    $dbError = "Unable to load expiration count.";
}


$lowItems = $connections->query("
    SELECT item_name, quantity, reorder_level
    FROM inventory
    WHERE quantity <= reorder_level
    ORDER BY quantity ASC
    LIMIT 5
");

if (!$lowItems) {
    $dbError = "Unable to load low-stock alerts.";
}

$expiringItems = $connections->query("
    SELECT item_name, expiration_date
    FROM inventory
    WHERE expiration_date IS NOT NULL
      AND expiration_date >= CURDATE()
      AND expiration_date <= DATE_ADD(
          CURDATE(),
          INTERVAL 30 DAY
      )
    ORDER BY expiration_date ASC
    LIMIT 5
");

if (!$expiringItems) {
    $dbError = "Unable to load expiring items.";
}

if ($isAdmin) {

    $recent = $connections->query("
        SELECT
            a.action,
            a.details,
            a.created_at,
            u.username
        FROM audit_logs a
        LEFT JOIN users u ON u.id = a.user_id
        ORDER BY a.id DESC
        LIMIT 8
    ");

    if (!$recent) {
        $dbError = "Unable to load recent activity.";
    }
}

function dashboardEscape($value)
{
    return htmlspecialchars(
        (string) ($value ?? ""),
        ENT_QUOTES,
        "UTF-8"
    );
}
?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>USAT Clinic | Dashboard</title>

    <link rel="stylesheet" href="style.css">

    <style>

        .dashboard-welcome {
            display: flex;
            justify-content: space-between;
            align-items: flex-end;
            gap: 20px;
            margin-bottom: 24px;
        }

        .dashboard-welcome .eyebrow {
            color: #4f7ca8;
            font-size: 11px;
            font-weight: 800;
            letter-spacing: 1.4px;
            text-transform: uppercase;
            margin-bottom: 6px;
        }

        .dashboard-welcome h1 {
            margin: 0;
        }

        .dashboard-date {
            color: #667085;
            font-size: 12px;
            padding: 9px 13px;
            background: rgba(255, 255, 255, .75);
            border: 1px solid #dce7f2;
            border-radius: 10px;
            white-space: nowrap;
        }


        .dashboard-cards {
            display: grid !important;
            grid-template-columns:
                repeat(4, minmax(0, 1fr));
            gap: 18px;
            margin: 0 0 24px;
            width: 100%;
            height: auto !important;
            overflow: visible !important;
        }

        .dashboard-cards .dashboard-card {
            display: flex !important;
            align-items: center;
            gap: 14px;
            min-width: 0;
            min-height: 140px;
            height: auto !important;
            padding: 22px;
            box-sizing: border-box;
            visibility: visible !important;
            opacity: 1 !important;
            border-radius: 15px;
            transition: transform .25s ease,
                        box-shadow .25s ease;
        }

        .dashboard-card:hover {
            transform: translateY(-4px);
            box-shadow: 0 10px 25px rgba(30, 64, 100, .12);
        }

        .dashboard-card .card-icon {
            flex-shrink: 0;
            font-size: 25px;
        }

        .dashboard-card .card-content {
            min-width: 0;
        }

        .dashboard-card .card-content span {
            display: block;
            font-size: 13px;
            overflow-wrap: anywhere;
        }

        .dashboard-card .card-content strong {
            display: block;
            margin: 7px 0;
            font-size: 30px;
            font-weight: 800;
            line-height: 1.2;
        }

        .dashboard-card .card-content small {
            display: block;
            font-size: 11px;
        }
        .dashboard-grid {
            display: grid !important;
            grid-template-columns:
                minmax(0, 1.55fr)
                minmax(280px, .75fr);
            gap: 18px;
            margin: 18px 0 24px;
            width: 100%;
            height: auto !important;
            overflow: visible !important;
        }

        .mini-panel {
            display: block !important;
            min-width: 0;
            min-height: 220px;
            height: auto !important;
            padding: 22px;
            box-sizing: border-box;
            overflow: visible !important;
            visibility: visible !important;
            opacity: 1 !important;
        }

        .mini-panel h3 {
            margin: 0 0 5px;
            font-size: 17px;
        }

        .mini-panel .mini-sub {
            margin: 0 0 15px;
            color: #667085;
            font-size: 12px;
        }

        .alert-list {
            display: flex;
            flex-direction: column;
            gap: 9px;
        }

        .alert-item {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 12px;
            padding: 11px 12px;
            border: 1px solid #e2eaf2;
            border-radius: 10px;
            background: #fbfdff;
            transition: .2s ease;
        }

        .alert-item:hover {
            transform: translateX(3px);
            border-color: #b9d7f2;
        }

        .alert-name {
            font-size: 13px;
            font-weight: 700;
            overflow-wrap: anywhere;
        }

        .alert-meta {
            font-size: 11px;
            color: #7b8798;
            margin-top: 3px;
        }

        .alert-value {
            font-size: 12px;
            font-weight: 800;
            text-align: right;
            overflow-wrap: anywhere;
        }

        .alert-low .alert-value {
            color: #b76e00;
        }

        .alert-exp .alert-value {
            color: #b42318;
        }

        .empty-state {
            color: #7b8798;
            font-size: 13px;
            padding: 18px 0;
        }

        .activity-panel {
            display: block !important;
            width: 100%;
            margin: 0 0 24px;
            box-sizing: border-box;
            overflow: hidden;
            visibility: visible !important;
            opacity: 1 !important;
        }

        .activity-table-wrapper {
            width: 100%;
            overflow-x: auto;
        }

        .activity-table {
            width: 100%;
            border-collapse: collapse;
        }

        .activity-table th,
        .activity-table td {
            padding: 12px 14px;
            text-align: left;
            border-bottom: 1px solid #e8edf3;
            font-size: 12px;
        }

        .activity-table th {
            color: #52657a;
            font-weight: 800;
            background: #f6f9fc;
            white-space: nowrap;
        }

        .activity-table td {
            overflow-wrap: anywhere;
        }

        .activity-row:hover {
            background: #f7fbff;
        }

        .activity-user {
            font-weight: 700;
        }

        .activity-table .badge {
            display: inline-block;
            padding: 5px 9px;
            border-radius: 6px;
            font-size: 10px;
            font-weight: 800;
            background: #e8f2ff;
            color: #245b96;
        }

        .dashboard-error {
            margin-bottom: 20px;
            padding: 14px;
            color: #842029;
            background: #f8d7da;
            border: 1px solid #f5c2c7;
            border-radius: 10px;
            font-size: 13px;
        }
        @media (max-width: 1200px) {
            .dashboard-cards {
                grid-template-columns: repeat(2, minmax(0, 1fr));
            }
        }

        @media (max-width: 950px) {
            .dashboard-grid {
                grid-template-columns: 1fr;
            }
        }

        @media (max-width: 600px) {
            .dashboard-welcome {
                align-items: flex-start;
                flex-direction: column;
            }

            .dashboard-date {
                width: fit-content;
            }

            .dashboard-cards {
                grid-template-columns: 1fr;
            }

            .dashboard-card .card-content strong {
                font-size: 25px;
            }
        }
    </style>

</head>

<body>

<?php include __DIR__ . "/nav.php"; ?>

<main class="container">


    <div class="dashboard-welcome">

        <div>
            <div class="eyebrow">
                USAT Clinic • Control Center
            </div>

            <h1>Dashboard</h1>

            <p class="muted">
                Clinic inventory overview and monitoring.
            </p>
        </div>

        <div class="dashboard-date">
            <?= date("F d, Y") ?>
        </div>

    </div>


    <?php if ($dbError !== ""): ?>

        <div class="dashboard-error">
            <?= dashboardEscape($dbError) ?>
            Please check your database tables and column names.
        </div>

    <?php endif; ?>

    <div class="cards dashboard-cards">

        <div class="card dashboard-card card-items">

            <div class="card-icon">▦</div>

            <div class="card-content">
                <span>Total Items</span>

                <strong class="count-up"
                        data-target="<?= $totalItems ?>">
                    <?= number_format($totalItems) ?>
                </strong>

                <small>Inventory records</small>
            </div>

        </div>

        <div class="card dashboard-card card-stock">

            <div class="card-icon">＋</div>

            <div class="card-content">
                <span>Total Stock</span>

                <strong class="count-up"
                        data-target="<?= $totalQty ?>">
                    <?= number_format($totalQty) ?>
                </strong>

                <small>Available units</small>
            </div>

        </div>

        <div class="card dashboard-card warning-card">

            <div class="card-icon">!</div>

            <div class="card-content">
                <span>Low Stock</span>

                <strong class="count-up"
                        data-target="<?= $lowStock ?>">
                    <?= number_format($lowStock) ?>
                </strong>

                <small>Needs attention</small>
            </div>

        </div>

        <div class="card dashboard-card danger-card">

            <div class="card-icon">⌛</div>

            <div class="card-content">
                <span>Expiring ≤ 30 Days</span>

                <strong class="count-up"
                        data-target="<?= $expiring ?>">
                    <?= number_format($expiring) ?>
                </strong>

                <small>Check soon</small>
            </div>

        </div>

    </div>


    <div class="dashboard-grid">

        <section class="panel mini-panel">

            <h3>Low Stock Alerts</h3>

            <p class="mini-sub">
                Items that reached their reorder level.
            </p>

            <div class="alert-list">

                <?php if ($lowItems && $lowItems->num_rows > 0): ?>

                    <?php while ($item = $lowItems->fetch_assoc()): ?>

                        <div class="alert-item alert-low">

                            <div>
                                <div class="alert-name">
                                    <?= dashboardEscape($item["item_name"]) ?>
                                </div>

                                <div class="alert-meta">
                                    Reorder level:
                                    <?= (int) $item["reorder_level"] ?>
                                </div>
                            </div>

                            <div class="alert-value">
                                <?= (int) $item["quantity"] ?> left
                            </div>

                        </div>

                    <?php endwhile; ?>

                <?php else: ?>

                    <div class="empty-state">
                        No low-stock items right now.
                    </div>

                <?php endif; ?>

            </div>

        </section>

        <section class="panel mini-panel">

            <h3>Expiring Soon</h3>

            <p class="mini-sub">
                Items expiring within the next 30 days.
            </p>

            <div class="alert-list">

                <?php if (
                    $expiringItems &&
                    $expiringItems->num_rows > 0
                ): ?>

                    <?php while (
                        $item = $expiringItems->fetch_assoc()
                    ): ?>

                        <div class="alert-item alert-exp">

                            <div>
                                <div class="alert-name">
                                    <?= dashboardEscape($item["item_name"]) ?>
                                </div>

                                <div class="alert-meta">
                                    Expiration date
                                </div>
                            </div>

                            <div class="alert-value">
                                <?= dashboardEscape(
                                    $item["expiration_date"]
                                ) ?>
                            </div>

                        </div>

                    <?php endwhile; ?>

                <?php else: ?>

                    <div class="empty-state">
                        No items expiring within the next 30 days.
                    </div>

                <?php endif; ?>

            </div>

        </section>

    </div>

    <?php if ($isAdmin): ?>

        <section class="panel activity-panel">

            <div class="panel-title">

                <div>
                    <h2 class="activity-title">
                        Recent Activity
                        <span class="live-dot"></span>
                    </h2>

                    <p class="activity-note">
                        Admin-only monitoring of important user
                        and inventory activities.
                    </p>
                </div>

                <a href="audit_logs.php">View all</a>

            </div>

            <div class="activity-table-wrapper">

                <table class="activity-table">

                    <thead>
                        <tr>
                            <th>User</th>
                            <th>Action</th>
                            <th>Details</th>
                            <th>Date</th>
                        </tr>
                    </thead>

                    <tbody>

                    <?php if ($recent && $recent->num_rows > 0): ?>

                        <?php while ($row = $recent->fetch_assoc()): ?>

                            <tr class="activity-row">

                                <td>
                                    <span class="activity-user">
                                        <?= dashboardEscape(
                                            $row["username"] ?? "System"
                                        ) ?>
                                    </span>
                                </td>

                                <td>
                                    <span class="badge action-badge">
                                        <?= dashboardEscape(
                                            $row["action"]
                                        ) ?>
                                    </span>
                                </td>

                                <td>
                                    <?= dashboardEscape(
                                        $row["details"] ?? ""
                                    ) ?>
                                </td>

                                <td>
                                    <?= dashboardEscape(
                                        $row["created_at"]
                                    ) ?>
                                </td>

                            </tr>

                        <?php endwhile; ?>

                    <?php else: ?>

                        <tr>
                            <td colspan="4" class="empty-state">
                                No recent activity recorded.
                            </td>
                        </tr>

                    <?php endif; ?>

                    </tbody>

                </table>

            </div>

        </section>

    <?php endif; ?>

</main>

<script nonce="<?= e(csp_nonce()) ?>">
document.addEventListener("DOMContentLoaded", function () {

    document.querySelectorAll(".count-up").forEach(function (el) {

        const target = Number(el.dataset.target || 0);
        const duration = 900;
        const start = performance.now();

        function animate(now) {

            const progress = Math.min(
                (now - start) / duration,
                1
            );

            const eased = 1 - Math.pow(1 - progress, 3);

            el.textContent = Math.floor(
                target * eased
            ).toLocaleString();

            if (progress < 1) {
                requestAnimationFrame(animate);
            }
        }

        requestAnimationFrame(animate);

    });

});
</script>

</body>
</html>