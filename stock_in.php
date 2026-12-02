<?php
/**
 * stock_in.php  -  record stock received
 *   C2 Admin/Staff only
 *   C3 server-side validation, prepared statements, transaction (integrity)
 *   C5 CSRF token
 *   C6 the supplier name is ENCRYPTED before it is stored in the database
 *   Extra B: audit trail (the supplier name is deliberately NOT copied into the log)
 *
 * The original page contained the "Add Item" form by mistake, so Stock In
 * could never work; it now has the item / quantity / supplier fields that the
 * handler always expected.
 */
require_once __DIR__ . "/auth.php";
requireRole(["Admin", "Staff"]);

$message = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    csrf_require();

    $item_id  = post_int("item_id", 1, 2147483647);
    $qty      = post_int("quantity", 1, 100000);
    $supplier = post_str("supplier");

    if ($item_id === null) {
        $message = "Please select a valid item.";
    } elseif ($qty === null) {
        $message = "Quantity must be a whole number between 1 and 100,000.";
    } elseif ($supplier !== "" && !valid_text($supplier, 2, 100)) {
        $message = "Supplier name must be 2 to 100 characters.";
    } else {
        $itemStmt = $connections->prepare("SELECT item_name FROM inventory WHERE id = ?");
        $itemStmt->bind_param("i", $item_id);
        $itemStmt->execute();
        $item = $itemStmt->get_result()->fetch_assoc();
        $itemStmt->close();

        if (!$item) {
            $message = "Selected inventory item was not found.";
        } else {
            $connections->begin_transaction();
            try {
                // Cap the stock level so the INT column can never overflow
                $stmt = $connections->prepare(
                    "UPDATE inventory SET quantity = quantity + ? WHERE id = ? AND quantity + ? <= 1000000000"
                );
                $stmt->bind_param("iii", $qty, $item_id, $qty);
                $stmt->execute();
                if ($stmt->affected_rows !== 1) {
                    $stmt->close();
                    throw new RuntimeException("limit");
                }
                $stmt->close();

                $user_id   = (int) $_SESSION["user"]["id"];
                $encrypted = encrypt_field($supplier);          // C6

                $stmt = $connections->prepare(
                    "INSERT INTO stock_in (item_id, quantity, supplier, user_id) VALUES (?, ?, ?, ?)"
                );
                $stmt->bind_param("iisi", $item_id, $qty, $encrypted, $user_id);
                $stmt->execute();
                $stmt->close();

                audit("STOCK_IN", "Stock In: {$qty} unit(s) of {$item["item_name"]}" . ($supplier !== "" ? " (supplier recorded, encrypted)" : ""));

                $connections->commit();
                header("Location: inventory.php");
                exit;

            } catch (Throwable $e) {
                $connections->rollback();
                $message = $e->getMessage() === "limit"
                    ? "That quantity would exceed the maximum stock level."
                    : "Unable to record Stock In. Please try again.";
                if ($e->getMessage() !== "limit") {
                    error_log("stock_in failed: " . $e->getMessage());
                }
            }
        }
    }
}

$items = $connections->query("SELECT id, item_name, quantity FROM inventory ORDER BY item_name");

$recent = $connections->query(
    "SELECT s.created_at, i.item_name, s.quantity, s.supplier, u.username
     FROM stock_in s
     JOIN inventory i ON i.id = s.item_id
     JOIN users u ON u.id = s.user_id
     ORDER BY s.id DESC
     LIMIT 200"
);
$stockInRows = $recent ? $recent->fetch_all(MYSQLI_ASSOC) : [];
$historyPerPage = 10;
$historyPages = max(1, (int) ceil(count($stockInRows) / $historyPerPage));
$historyPage = max(1, min($historyPages, (int) ($_GET["history_page"] ?? 1)));
$historyRows = array_slice($stockInRows, ($historyPage - 1) * $historyPerPage, $historyPerPage);
?>
<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><title>USAT Clinic | Stock In</title><link rel="stylesheet" href="style.css"></head>
<body>
<?php include __DIR__ . "/nav.php"; ?>
<main class="container narrow">
<div class="page-head"><div><h1>Stock In</h1><p class="muted">Record medicine or supplies received.</p></div></div>
<section class="panel">
<?php if ($message): ?><div class="alert danger"><?= e($message) ?></div><?php endif; ?>
<form method="POST">
<?= csrf_field() ?>
<label for="item_id">Item</label>
<select name="item_id" id="item_id" required>
<?php while ($i = $items->fetch_assoc()): ?>
    <option value="<?= (int) $i["id"] ?>"<?= ((int) ($_POST["item_id"] ?? 0) === (int) $i["id"]) ? " selected" : "" ?>><?= e($i["item_name"]) ?> (Available: <?= (int) $i["quantity"] ?>)</option>
<?php endwhile; ?>
</select>
<label for="quantity">Quantity Received</label>
<input type="number" name="quantity" id="quantity" min="1" max="100000" step="1" value="<?= e($_POST["quantity"] ?? "") ?>" required>
<label for="supplier">Supplier (optional)</label>
<input type="text" name="supplier" id="supplier" maxlength="100" value="<?= e($_POST["supplier"] ?? "") ?>">
<div class="actions"><button class="btn primary" type="submit">Record Stock In</button><a class="btn" href="inventory.php">Cancel</a></div>
</form>
</section>

<section class="panel" style="margin-top:20px">
<h2>Recent Stock In</h2>
<table>
<tr><th>Date</th><th>Item</th><th>Qty</th><th>Supplier</th><th>Received by</th></tr>
<?php foreach ($historyRows as $r): ?>
<tr>
    <td><?= e($r["created_at"]) ?></td>
    <td><?= e($r["item_name"]) ?></td>
    <td><?= (int) $r["quantity"] ?></td>
    <td><?= e(decrypt_field($r["supplier"])) ?></td>
    <td><?= e($r["username"]) ?></td>
</tr>
<?php endforeach; ?>
</table>
<?php if ($historyPages > 1): ?>
<nav class="pagination" aria-label="Stock In history pages">
<span class="pagination-info">Page <?= $historyPage ?> of <?= $historyPages ?></span>
<div class="pagination-controls">
<?php if ($historyPage > 1): ?><a href="?history_page=<?= $historyPage - 1 ?>">Previous</a><?php endif; ?>
<?php for ($p=max(1,$historyPage-2); $p<=min($historyPages,$historyPage+2); $p++): ?><a class="<?= $p===$historyPage?'active':'' ?>" href="?history_page=<?= $p ?>" <?= $p===$historyPage?'aria-current="page"':'' ?>><?= $p ?></a><?php endfor; ?>
<?php if ($historyPage < $historyPages): ?><a href="?history_page=<?= $historyPage + 1 ?>">Next</a><?php endif; ?>
</div></nav><?php endif; ?>
</section>
</main>
</body>
</html>
