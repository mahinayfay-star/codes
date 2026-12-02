<?php
require_once __DIR__ . "/auth.php";
requireRole(["Admin", "Staff", "Viewer"]);


$role = $_SESSION["user"]["role"] ?? "";

$isAdmin = ($role === "Admin");
$canManageInventory = in_array($role, ["Admin", "Staff"], true);

$q = trim($_GET["q"] ?? "");

$q = mb_substr($q, 0, 100);

$items = false;
$errorMessage = "";

if ($q !== "") {

    $stmt = $connections->prepare("
        SELECT *
        FROM inventory
        WHERE item_name LIKE ?
           OR category LIKE ?
        ORDER BY item_name ASC
    ");

    if ($stmt) {

        $like = "%" . $q . "%";

        $stmt->bind_param("ss", $like, $like);

        if ($stmt->execute()) {
            $items = $stmt->get_result();
        } else {
            $errorMessage = "Unable to retrieve inventory items.";
        }

        $stmt->close();

    } else {
        $errorMessage = "Unable to prepare the inventory search.";
    }

} else {

    $items = $connections->query("
        SELECT *
        FROM inventory
        ORDER BY item_name ASC
    ");

    if (!$items) {
        $errorMessage = "Unable to load inventory items.";
    }
}

function inventoryEscape($value)
{
    return htmlspecialchars(
        (string) ($value ?? ""),
        ENT_QUOTES,
        "UTF-8"
    );
}


// Pagination: keep search filters while moving between pages.
$allInventoryRows = [];
if ($items) {
    while ($record = $items->fetch_assoc()) {
        $allInventoryRows[] = $record;
    }
}
$totalRecords = count($allInventoryRows);
$perPage = 10;
$totalPages = max(1, (int) ceil($totalRecords / $perPage));
$currentPage = max(1, min($totalPages, (int) ($_GET["page"] ?? 1)));
$offset = ($currentPage - 1) * $perPage;
$pageRows = array_slice($allInventoryRows, $offset, $perPage);

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>USAT Clinic | Inventory</title>

    <link rel="stylesheet" href="style.css">

    <style>

        .inventory-head {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 18px;
            margin-bottom: 24px;
        }

        .inventory-head h1 {
            margin: 0;
        }

        .inventory-head .muted {
            margin-top: 7px;
        }
        .inventory-search {
            display: flex;
            align-items: center;
            flex-wrap: wrap;
            gap: 10px;
            margin-bottom: 20px;
        }

        .inventory-search input {
            flex: 1;
            min-width: 200px;
            max-width: 450px;
            padding: 11px 14px;
            border: 1px solid #d5e0eb;
            border-radius: 9px;
            font-size: 13px;
            outline: none;
            transition: border-color 0.2s ease,
                        box-shadow 0.2s ease;
        }

        .inventory-search input:focus {
            border-color: #4389c7;
            box-shadow: 0 0 0 3px rgba(67, 137, 199, 0.12);
        }

        .inventory-search button {
            cursor: pointer;
        }

        .inventory-clear {
            color: #52657a;
            font-size: 13px;
            text-decoration: none;
            padding: 9px 12px;
        }

        .inventory-clear:hover {
            color: #1768ac;
        }

        .inventory-panel {
            padding: 0;
            overflow: hidden;
        }

        .inventory-table-wrapper {
            width: 100%;
            overflow-x: auto;
        }

        .inventory-table {
            width: 100%;
            border-collapse: collapse;
            min-width: 750px;
        }

        .inventory-table th,
        .inventory-table td {
            padding: 14px 16px;
            text-align: left;
            border-bottom: 1px solid #e7edf4;
            font-size: 13px;
        }

        .inventory-table th {
            background: #f4f8fc;
            color: #50657b;
            font-weight: 800;
            white-space: nowrap;
        }

        .inventory-table tbody tr {
            transition: background 0.2s ease;
        }

        .inventory-table tbody tr:hover {
            background: #f7fbff;
        }

        .inventory-table tbody tr:last-child td {
            border-bottom: none;
        }

        .inventory-item-name {
            font-weight: 700;
            color: #243b53;
        }

        .stock-badge {
            display: inline-block;
            padding: 5px 9px;
            border-radius: 7px;
            font-size: 10px;
            font-weight: 800;
            white-space: nowrap;
        }

        .stock-available {
            color: #187647;
            background: #e7f7ed;
        }

        .stock-low {
            color: #a15c00;
            background: #fff3d6;
        }

        .stock-empty {
            color: #b42318;
            background: #feeceb;
        }

        .expiry-expired {
            color: #b42318;
            font-weight: 800;
        }

        .expiry-soon {
            color: #a15c00;
            font-weight: 700;
        }

        .inventory-actions {
            white-space: nowrap;
        }

        .inventory-actions a {
            display: inline-block;
            margin-right: 8px;
            text-decoration: none;
            font-size: 12px;
            font-weight: 700;
        }

        .inventory-edit {
            color: #1768ac;
        }

        .inventory-delete {
            color: #b42318;
        }

        .inventory-edit:hover,
        .inventory-delete:hover {
            text-decoration: underline;
        }

        .inventory-empty {
            padding: 35px 20px;
            text-align: center;
            color: #758397;
            font-size: 13px;
        }

        .inventory-error {
            padding: 13px 15px;
            margin-bottom: 18px;
            border: 1px solid #f2b8b5;
            border-radius: 9px;
            background: #fff0ef;
            color: #a61b1b;
            font-size: 13px;
        }

        .inventory-count {
            padding: 14px 16px;
            color: #667085;
            font-size: 12px;
            border-bottom: 1px solid #e7edf4;
        }

        @media (max-width: 650px) {

            .inventory-head {
                align-items: flex-start;
                flex-direction: column;
            }

            .inventory-search {
                align-items: stretch;
            }

            .inventory-search input {
                min-width: 100%;
                max-width: 100%;
            }

            .inventory-search button {
                flex: 1;
            }

        }

    </style>

</head>

<body>

<?php include __DIR__ . "/nav.php"; ?>

<main class="container">

    <div class="page-head inventory-head">

        <div>

            <h1>Inventory</h1>

            <p class="muted">
                Medicines and medical supplies
            </p>

        </div>

        <?php if ($canManageInventory): ?>

            <a class="btn" href="add_item.php">
                + Add Item
            </a>

        <?php endif; ?>

    </div>

    <form method="get"
          action="inventory.php"
          class="search-form inventory-search">

        <input
            type="search"
            name="q"
            placeholder="Search by item name or category..."
            value="<?= inventoryEscape($q) ?>"
            maxlength="100"
            aria-label="Search inventory"
        >

        <button type="submit" class="btn">
            Search
        </button>

        <?php if ($q !== ""): ?>

            <a href="inventory.php" class="inventory-clear">
                Clear Search
            </a>

        <?php endif; ?>

    </form>

    <?php if ($errorMessage !== ""): ?>

        <div class="inventory-error">
            <?= inventoryEscape($errorMessage) ?>
        </div>

    <?php endif; ?>

    <section class="panel inventory-panel">

        <?php if ($totalRecords > 0): ?>

            <div class="inventory-count">

                <?php if ($q !== ""): ?>

                    Search results for
                    <strong><?= inventoryEscape($q) ?></strong>:

                <?php else: ?>

                    Showing all inventory items.

                <?php endif; ?>

                <?= $totalRecords ?>
                record(s)

            </div>


            <div class="inventory-table-wrapper">

                <table class="inventory-table">

                    <thead>

                        <tr>

                            <th>Item</th>

                            <th>Category</th>

                            <th>Quantity</th>

                            <th>Unit</th>

                            <th>Expiration Date</th>

                            <th>Status</th>

                            <?php if ($canManageInventory): ?>

                                <th>Actions</th>

                            <?php endif; ?>

                        </tr>

                    </thead>

                    <tbody>

                    <?php foreach ($pageRows as $row): ?>

                        <?php

                        $quantity = (int) ($row["quantity"] ?? 0);

                        $reorderLevel = (int) (
                            $row["reorder_level"] ?? 0
                        );

                        $expirationDate = (
                            $row["expiration_date"] ?? ""
                        );

                        // Stock status
                        if ($quantity <= 0) {

                            $stockStatus = "Out of Stock";
                            $stockClass = "stock-empty";

                        } elseif ($quantity <= $reorderLevel) {

                            $stockStatus = "Low Stock";
                            $stockClass = "stock-low";

                        } else {

                            $stockStatus = "In Stock";
                            $stockClass = "stock-available";

                        }

                        $expiryClass = "";

                        if (
                            $expirationDate !== "" &&
                            $expirationDate !== "0000-00-00"
                        ) {

                            $today = date("Y-m-d");

                            $warningDate = date(
                                "Y-m-d",
                                strtotime("+30 days")
                            );

                            if ($expirationDate < $today) {

                                $expiryClass = "expiry-expired";

                            } elseif ($expirationDate <= $warningDate) {

                                $expiryClass = "expiry-soon";

                            }

                        }

                        ?>

                        <tr>

                            <td>
                                <span class="inventory-item-name">
                                    <?= inventoryEscape(
                                        $row["item_name"] ?? ""
                                    ) ?>
                                </span>
                            </td>

                            <td>
                                <?= inventoryEscape(
                                    $row["category"] ?? ""
                                ) ?>
                            </td>

                            <td>
                                <?= $quantity ?>
                            </td>

                            <td>
                                <?= inventoryEscape(
                                    $row["unit"] ?? ""
                                ) ?>
                            </td>

                            <td>

                                <?php if (
                                    $expirationDate !== "" &&
                                    $expirationDate !== "0000-00-00"
                                ): ?>

                                    <span class="<?= $expiryClass ?>">

                                        <?= inventoryEscape(
                                            $expirationDate
                                        ) ?>

                                    </span>

                                <?php else: ?>

                                    <span class="muted">N/A</span>

                                <?php endif; ?>

                            </td>

                            <td>

                                <span class="stock-badge <?= $stockClass ?>">
                                    <?= inventoryEscape($stockStatus) ?>
                                </span>

                            </td>

                            <?php if ($canManageInventory): ?>

                                <td class="inventory-actions">

                                    <a
                                        class="inventory-edit"
                                        href="inventory_edit.php?id=<?= (int) ($row["id"] ?? 0) ?>"
                                    >
                                        Edit
                                    </a>

                                    <?php if ($isAdmin): ?>

                                        <form method="POST" action="inventory_delete.php" data-confirm="Are you sure you want to delete this inventory item?">
                                            <?= csrf_field() ?>
                                            <input type="hidden" name="id" value="<?= (int) ($row["id"] ?? 0) ?>">
                                            <button type="submit" class="inventory-delete">Delete</button>
                                        </form>

                                    <?php endif; ?>

                                </td>

                            <?php endif; ?>

                        </tr>

                    <?php endforeach; ?>

                    </tbody>

                </table>

            </div>

        <?php else: ?>

            <div class="inventory-empty">

                <?php if ($errorMessage !== ""): ?>

                    Inventory records could not be displayed.

                <?php elseif ($q !== ""): ?>

                    No items found for
                    <strong><?= inventoryEscape($q) ?></strong>.

                    <br><br>

                    <a href="inventory.php">
                        View all inventory
                    </a>

                <?php else: ?>

                    No inventory items available yet.

                    <?php if ($canManageInventory): ?>

                        <br><br>

                        <a href="add_item.php">
                            Add your first inventory item
                        </a>

                    <?php endif; ?>

                <?php endif; ?>

            </div>

        <?php endif; ?>

        <?php if ($totalPages > 1): ?>
            <nav class="pagination" aria-label="Inventory pages">
                <span class="pagination-info">Page <?= $currentPage ?> of <?= $totalPages ?></span>
                <div class="pagination-controls">
                    <?php if ($currentPage > 1): ?><a href="?<?= http_build_query(["q" => $q, "page" => $currentPage - 1]) ?>">Previous</a><?php endif; ?>
                    <?php for ($p = max(1, $currentPage - 2); $p <= min($totalPages, $currentPage + 2); $p++): ?>
                        <a class="<?= $p === $currentPage ? "active" : "" ?>" href="?<?= http_build_query(["q" => $q, "page" => $p]) ?>" <?= $p === $currentPage ? 'aria-current="page"' : "" ?>><?= $p ?></a>
                    <?php endfor; ?>
                    <?php if ($currentPage < $totalPages): ?><a href="?<?= http_build_query(["q" => $q, "page" => $currentPage + 1]) ?>">Next</a><?php endif; ?>
                </div>
            </nav>
        <?php endif; ?>

    </section>

</main>

</body>
</html>
