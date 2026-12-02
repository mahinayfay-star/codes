<?php
/**
 * inventory_delete.php  -  delete an inventory record
 * (linked from inventory.php but missing from the original archive)
 *
 *   C2 Admin only - checked on the server, not just hidden in the menu
 *   C5 POST + CSRF token (the original link was a GET request: any web page
 *      could have deleted items just by embedding <img src="...delete?id=1">)
 *   Extra B: audit trail records what was deleted and by whom
 */
require_once __DIR__ . "/auth.php";
requireRole(["Admin"]);

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
    header("Location: inventory.php");
    exit;
}

csrf_require();

$id = post_int("id", 1, 2147483647);
if ($id === null) {
    header("Location: inventory.php");
    exit;
}

$stmt = $connections->prepare("SELECT item_name, category, quantity, unit FROM inventory WHERE id = ?");
$stmt->bind_param("i", $id);
$stmt->execute();
$item = $stmt->get_result()->fetch_assoc();
$stmt->close();

if ($item) {
    $stmt = $connections->prepare("DELETE FROM inventory WHERE id = ?");
    $stmt->bind_param("i", $id);
    $stmt->execute();
    $stmt->close();

    audit("DELETE_ITEM", "Deleted item #{$id} '{$item["item_name"]}' ({$item["category"]}, {$item["quantity"]} {$item["unit"]} in stock)");
}

header("Location: inventory.php");
exit;
