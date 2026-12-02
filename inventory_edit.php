<?php
/**
 * inventory_edit.php  -  update an inventory record
 * (this page was linked from inventory.php but missing from the original archive)
 *
 *   C2 Admin/Staff only
 *   C3 server-side validation, prepared statements, ?id= must be a positive integer
 *   C5 CSRF token
 *   Extra B: audit trail records OLD -> NEW values for every changed field
 *
 * Quantity is NOT editable here on purpose: stock only changes through Stock In /
 * Stock Out so that every change has a record (integrity of the stock ledger).
 */
require_once __DIR__ . "/auth.php";
requireRole(["Admin", "Staff"]);

$id = get_int("id");
if ($id === null) {
    http_response_code(400);
    render_error_page("Invalid request", "The item you asked for does not exist.");
    exit;
}

$stmt = $connections->prepare("SELECT id, item_name, category, unit, reorder_level, expiration_date FROM inventory WHERE id = ?");
$stmt->bind_param("i", $id);
$stmt->execute();
$item = $stmt->get_result()->fetch_assoc();
$stmt->close();

if (!$item) {
    http_response_code(404);
    render_error_page("Item not found", "The item you asked for does not exist.");
    exit;
}

$errors = [];
$form = [
    "item_name"       => $item["item_name"],
    "category"        => $item["category"],
    "unit"            => $item["unit"],
    "reorder_level"   => (string) $item["reorder_level"],
    "expiration_date" => $item["expiration_date"] ?? "",
];

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    csrf_require();

    foreach ($form as $k => $_) {
        $form[$k] = post_str($k);
    }
    $reorder = post_int("reorder_level", 0, 1000000);

    if (!valid_text($form["item_name"], 2, 150))              $errors[] = "Item name is required (2 to 150 characters).";
    if (!in_array($form["category"], ITEM_CATEGORIES, true))  $errors[] = "Please choose a valid category.";
    if (!valid_text($form["unit"], 1, 50))                    $errors[] = "Unit is required (up to 50 characters).";
    if ($reorder === null)                                    $errors[] = "Reorder level must be a whole number from 0 to 1,000,000.";
    if ($form["expiration_date"] !== "" && !valid_date($form["expiration_date"])) $errors[] = "Expiration date is not a valid date.";

    if (!$errors) {
        $exp = $form["expiration_date"] === "" ? null : $form["expiration_date"];

        // Work out exactly what changed (for the audit trail)
        $changes = [];
        $pairs = [
            "name"     => [$item["item_name"], $form["item_name"]],
            "category" => [$item["category"], $form["category"]],
            "unit"     => [$item["unit"], $form["unit"]],
            "reorder"  => [(string) $item["reorder_level"], (string) $reorder],
            "expires"  => [$item["expiration_date"] ?? "n/a", $exp ?? "n/a"],
        ];
        foreach ($pairs as $field => [$before, $after]) {
            if ((string) $before !== (string) $after) {
                $changes[] = "{$field}: '{$before}' -> '{$after}'";
            }
        }

        $stmt = $connections->prepare(
            "UPDATE inventory SET item_name = ?, category = ?, unit = ?, reorder_level = ?, expiration_date = ? WHERE id = ?"
        );
        $stmt->bind_param("sssisi", $form["item_name"], $form["category"], $form["unit"], $reorder, $exp, $id);
        $stmt->execute();
        $stmt->close();

        audit("EDIT_ITEM", "Edited item #{$id}: " . ($changes ? implode("; ", $changes) : "no changes"));
        header("Location: inventory.php");
        exit;
    }
}
?>
<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><title>USAT Clinic | Edit Item</title><link rel="stylesheet" href="style.css"></head>
<body>
<?php include __DIR__ . "/nav.php"; ?>
<main class="container narrow">
<div class="page-head"><div><h1>Edit Inventory Item</h1><p class="muted">Update the details of this record. Use Stock In / Stock Out to change the quantity.</p></div></div>
<section class="panel">
<?php if ($errors): ?><div class="alert danger"><?php foreach ($errors as $err): ?><div><?= e($err) ?></div><?php endforeach; ?></div><?php endif; ?>
<form method="POST">
<?= csrf_field() ?>
<label>Item Name</label><input name="item_name" maxlength="150" value="<?= e($form["item_name"]) ?>" required>
<label>Category</label>
<select name="category" required>
<?php foreach (ITEM_CATEGORIES as $c): ?><option<?= $form["category"] === $c ? " selected" : "" ?>><?= e($c) ?></option><?php endforeach; ?>
</select>
<label>Unit</label><input name="unit" maxlength="50" value="<?= e($form["unit"]) ?>" required>
<label>Reorder Level</label><input type="number" name="reorder_level" min="0" max="1000000" step="1" value="<?= e($form["reorder_level"]) ?>" required>
<label>Expiration Date</label><input type="date" name="expiration_date" value="<?= e($form["expiration_date"]) ?>">
<div class="actions"><button class="btn primary" type="submit">Save Changes</button><a class="btn" href="inventory.php">Cancel</a></div>
</form>
</section>
</main>
</body>
</html>
