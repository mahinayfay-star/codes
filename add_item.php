<?php
/**
 * add_item.php  -  create an inventory record
 *   C2 Admin/Staff only (Viewer gets 403, checked on the server)
 *   C3 every field validated on the server; prepared statement
 *   C5 CSRF token
 *   Extra B: audit trail entry (who / what / when / IP)
 */
require_once __DIR__ . "/auth.php";
requireRole(["Admin", "Staff"]);

$errors = [];
$old = ["item_name" => "", "category" => "Medicine", "unit" => "", "quantity" => "0",
        "reorder_level" => "10", "expiration_date" => ""];

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    csrf_require();

    foreach ($old as $k => $_) {
        $old[$k] = post_str($k);
    }

    $name       = $old["item_name"];
    $category   = $old["category"];
    $unit       = $old["unit"];
    $quantity   = post_int("quantity", 0, 1000000);
    $reorder    = post_int("reorder_level", 0, 1000000);
    $expiration = $old["expiration_date"];

    if (!valid_text($name, 2, 150))               $errors[] = "Item name is required (2 to 150 characters).";
    if (!in_array($category, ITEM_CATEGORIES, true)) $errors[] = "Please choose a valid category.";
    if (!valid_text($unit, 1, 50))                $errors[] = "Unit is required (up to 50 characters).";
    if ($quantity === null)                       $errors[] = "Quantity must be a whole number from 0 to 1,000,000.";
    if ($reorder === null)                        $errors[] = "Reorder level must be a whole number from 0 to 1,000,000.";
    if ($expiration !== "" && !valid_date($expiration)) $errors[] = "Expiration date is not a valid date.";

    if (!$errors) {
        $exp = $expiration === "" ? null : $expiration;

        $stmt = $connections->prepare(
            "INSERT INTO inventory (item_name, category, unit, quantity, reorder_level, expiration_date)
             VALUES (?, ?, ?, ?, ?, ?)"
        );
        $stmt->bind_param("sssiis", $name, $category, $unit, $quantity, $reorder, $exp);
        $stmt->execute();
        $newId = (int) $stmt->insert_id;
        $stmt->close();

        audit("ADD_ITEM", "Added item #{$newId} '{$name}' ({$category}, qty {$quantity} {$unit}, reorder at {$reorder}, expires " . ($exp ?? "n/a") . ")");
        header("Location: inventory.php");
        exit;
    }
}
?>
<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><title>USAT Clinic | Add Item</title><link rel="stylesheet" href="style.css"></head>
<body>
<?php include __DIR__ . "/nav.php"; ?>
<main class="container narrow">
<div class="page-head"><div><h1>Add Inventory Item</h1><p class="muted">Create a new medicine or supply record.</p></div></div>
<section class="panel">
<?php if ($errors): ?><div class="alert danger"><?php foreach ($errors as $err): ?><div><?= e($err) ?></div><?php endforeach; ?></div><?php endif; ?>
<form method="POST">
<?= csrf_field() ?>
<label>Item Name</label><input name="item_name" maxlength="150" value="<?= e($old["item_name"]) ?>" required>
<label>Category</label>
<select name="category" required>
<?php foreach (ITEM_CATEGORIES as $c): ?><option<?= $old["category"] === $c ? " selected" : "" ?>><?= e($c) ?></option><?php endforeach; ?>
</select>
<label>Unit</label><input name="unit" maxlength="50" placeholder="box, bottle, piece, tablet..." value="<?= e($old["unit"]) ?>" required>
<label>Initial Quantity</label><input type="number" name="quantity" min="0" max="1000000" step="1" value="<?= e($old["quantity"]) ?>" required>
<label>Reorder Level</label><input type="number" name="reorder_level" min="0" max="1000000" step="1" value="<?= e($old["reorder_level"]) ?>" required>
<label>Expiration Date</label><input type="date" name="expiration_date" value="<?= e($old["expiration_date"]) ?>">
<div class="actions"><button class="btn primary" type="submit">Save Item</button><a class="btn" href="inventory.php">Cancel</a></div>
</form>
</section>
</main>
</body>
</html>
