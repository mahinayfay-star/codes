<?php

require_once __DIR__ . "/auth.php";
requireRole(["Admin"]);

require_once "connection.php";

$result = $connections->query(
    "SELECT id, username, role, status
     FROM users
     ORDER BY id ASC"
);
$userRows = $result ? $result->fetch_all(MYSQLI_ASSOC) : [];
$perPage = 10;
$totalPages = max(1, (int) ceil(count($userRows) / $perPage));
$currentPage = max(1, min($totalPages, (int) ($_GET["page"] ?? 1)));
$pageRows = array_slice($userRows, ($currentPage - 1) * $perPage, $perPage);

?>

<!DOCTYPE html>
<html>

<head>

    <title>User Management - USAT Clinic</title>

    <link rel="stylesheet" href="style.css">

    <style>


        .user-management-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 20px;
        }

        .user-management-header h2 {
            margin: 0;
        }


        .add-user-btn {
            display: inline-block;
            padding: 10px 18px;
            background: linear-gradient(135deg, #0d6efd, #004aad);
            color: white;
            text-decoration: none;
            border-radius: 8px;
            font-size: 14px;
            font-weight: 700;
            transition: all 0.2s ease;
        }

        .add-user-btn:hover {
            background: linear-gradient(135deg, #004aad, #003580);
            color: white;
            transform: translateY(-1px);
            box-shadow: 0 5px 12px rgba(0, 74, 173, 0.25);
            cursor: pointer;
        }


        .status-badge {
            display: inline-block;
            padding: 6px 14px;
            border-radius: 20px;
            font-size: 13px;
            font-weight: 700;
            letter-spacing: 0.3px;
        }

        .status-badge.active {
            background: #e8f7ee;
            color: #198754;
            border: 1px solid #b7e4c7;
        }

        .status-badge.inactive {
            background: #f1f3f5;
            color: #6c757d;
            border: 1px solid #ced4da;
        }


        .user-action-form {
            margin: 0;
        }


        .status-btn {
            min-width: 105px;
            padding: 8px 15px;
            border-radius: 8px;
            font-size: 13px;
            font-weight: 700;
            cursor: pointer;
            transition: all 0.2s ease;
        }

        .deactivate-btn {
            background: #fff1f1;
            color: #c62828;
            border: 1px solid #f0b5b5;
        }

        .deactivate-btn:hover {
            background: #a61e1e;
            color: white;
            border-color: #a61e1e;
            box-shadow: 0 5px 12px rgba(198, 40, 40, 0.25);
            transform: translateY(-1px);
            cursor: pointer;
        }

        .activate-btn {
            background: #eaf7ef;
            color: #198754;
            border: 1px solid #b7e4c7;
        }

        .activate-btn:hover {
            background: #146c43;
            color: white;
            border-color: #146c43;
            box-shadow: 0 5px 12px rgba(25, 135, 84, 0.25);
            transform: translateY(-1px);
            cursor: pointer;
        }


        .current-account {
            color: #6c757d;
            font-size: 13px;
            font-style: italic;
        }

    </style>

</head>

<body>

<?php require_once __DIR__ . "/nav.php"; ?>

<div class="container">

    <div class="user-management-header">

        <h2>User Management</h2>

        <a href="add_user.php" class="add-user-btn">
            + Add User
        </a>

    </div>

    <table>

        <thead>

            <tr>

                <th>ID</th>
                <th>Username</th>
                <th>Role</th>
                <th>Status</th>
                <th>Action</th>

            </tr>

        </thead>

        <tbody>

        <?php foreach ($pageRows as $user): ?>

            <tr>

                <!-- ID -->
                <td>
                    <?php echo htmlspecialchars($user["id"]); ?>
                </td>

                <!-- USERNAME -->
                <td>
                    <?php echo htmlspecialchars($user["username"]); ?>
                </td>

                <!-- ROLE -->
                <td>
                    <?php echo htmlspecialchars($user["role"]); ?>
                </td>

                <!-- STATUS -->
                <td>

                    <span class="status-badge <?php echo $user["status"] === "Active" ? "active" : "inactive"; ?>">

                        <?php echo htmlspecialchars($user["status"]); ?>

                    </span>

                </td>

                <!-- ACTION -->
                <td>

                    <?php if ($user["username"] !== $_SESSION["user"]["username"]): ?>

                        <form
                            action="toggle_user.php"
                            method="POST"
                            class="user-action-form"
                            data-confirm="Are you sure you want to change this account status?"
                        >
                            <?= csrf_field() ?>

                            <input
                                type="hidden"
                                name="user_id"
                                value="<?php echo (int) $user["id"]; ?>"
                            >

                            <?php if ($user["status"] === "Active"): ?>

                                <button
                                    type="submit"
                                    class="status-btn deactivate-btn"
                                >
                                    Deactivate
                                </button>

                            <?php else: ?>

                                <button
                                    type="submit"
                                    class="status-btn activate-btn"
                                >
                                    Activate
                                </button>

                            <?php endif; ?>

                        </form>

                    <?php else: ?>

                        <span class="current-account">
                            Current Account
                        </span>

                    <?php endif; ?>

                </td>

            </tr>

        <?php endforeach; ?>

        </tbody>

    </table>
    <?php if ($totalPages > 1): ?>
    <nav class="pagination" aria-label="User pages">
        <span class="pagination-info">Page <?= $currentPage ?> of <?= $totalPages ?></span>
        <div class="pagination-controls">
            <?php if ($currentPage > 1): ?><a href="?page=<?= $currentPage - 1 ?>">Previous</a><?php endif; ?>
            <?php for ($p=max(1,$currentPage-2); $p<=min($totalPages,$currentPage+2); $p++): ?><a class="<?= $p===$currentPage?'active':'' ?>" href="?page=<?= $p ?>" <?= $p===$currentPage?'aria-current="page"':'' ?>><?= $p ?></a><?php endfor; ?>
            <?php if ($currentPage < $totalPages): ?><a href="?page=<?= $currentPage + 1 ?>">Next</a><?php endif; ?>
        </div>
    </nav>
    <?php endif; ?>

</div>

</body>

</html>