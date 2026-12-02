<?php
/**
 * stock_out.php  -  record stock released / used
 *   C2 Admin/Staff only   C3 server-side validation + prepared statements
 *   C5 CSRF token         C7 generic error message (details go to the error log)
 */
require_once __DIR__ . "/auth.php";
requireRole(["Admin", "Staff"]);

$message = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    csrf_require();

    $item_id = post_int("item_id", 1, 2147483647);
    $qty     = post_int("quantity", 1, 100000);
    $purpose = post_str("purpose");

    if ($item_id === null) {
        $message = "Please select a valid item.";
    } elseif ($qty === null) {
        $message = "Quantity must be a whole number between 1 and 100,000.";
    } elseif (!valid_text($purpose, 3, 255)) {
        $message = "Purpose is required (3 to 255 characters).";
    } else {
        $stmt = $connections->prepare("SELECT item_name, quantity FROM inventory WHERE id = ?");
        $stmt->bind_param("i", $item_id);
        $stmt->execute();
        $item = $stmt->get_result()->fetch_assoc();
        $stmt->close();

        if (!$item) {
            $message = "Item not found.";
        } elseif ($qty > $item["quantity"]) {
            $message = "Not enough stock available.";
        } else {
            $connections->begin_transaction();

            try {
                // Recheck stock while updating so two people cannot release the same units
                $stmt = $connections->prepare(
                    "UPDATE inventory SET quantity = quantity - ? WHERE id = ? AND quantity >= ?"
                );
                $stmt->bind_param("iii", $qty, $item_id, $qty);
                $stmt->execute();

                if ($stmt->affected_rows !== 1) {
                    $stmt->close();
                    throw new Exception("Not enough stock available.");
                }
                $stmt->close();

                $user_id = (int) $_SESSION["user"]["id"];

                $stmt = $connections->prepare(
                    "INSERT INTO stock_out (item_id, quantity, purpose, user_id) VALUES (?, ?, ?, ?)"
                );
                $stmt->bind_param("iisi", $item_id, $qty, $purpose, $user_id);
                $stmt->execute();
                $stmt->close();

                audit("STOCK_OUT", "Stock Out: {$qty} unit(s) of {$item["item_name"]}. Purpose: {$purpose}");

                $connections->commit();

                header("Location: inventory.php");
                exit;

            } catch (Throwable $e) {
                $connections->rollback();

                if ($e->getMessage() === "Not enough stock available.") {
                    $message = "Not enough stock available.";
                } else {
                    error_log("stock_out failed: " . $e->getMessage());
                    $message = "Unable to record Stock Out. Please try again.";
                }
            }
        }
    }
}

$items = $connections->query(
    "SELECT id, item_name, quantity
     FROM inventory
     ORDER BY item_name"
);
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>USAT Clinic | Stock Out</title>

    <link rel="stylesheet" href="style.css">

    <style>
        /* Quantity validation */
        .stockout-invalid {
            border: 2px solid #dc2626 !important;
            box-shadow: 0 0 0 3px rgba(220, 38, 38, 0.12) !important;
        }

        .stockout-valid {
            border: 1px solid #cbd5e1;
        }

        .stockout-warning {
            display: none;
            color: #b91c1c;
            background: #fef2f2;
            border: 1px solid #fecaca;
            border-radius: 8px;
            padding: 10px 14px;
            margin: -7px 0 16px;
            font-size: 14px;
        }

        .stockout-warning.show {
            display: block;
        }
    </style>
</head>

<body>

<?php include __DIR__ . "/nav.php"; ?>

<main class="container narrow">

    <h1>Stock Out</h1>
    <p class="muted">Record medicine or supplies used/released.</p>

    <section class="panel">

        <?php if ($message): ?>
            <div class="alert danger" role="alert">
                <?= htmlspecialchars($message, ENT_QUOTES, "UTF-8") ?>
            </div>
        <?php endif; ?>

        <form method="POST" id="stockOutForm">

            <?= csrf_field() ?>

            <label for="item_id">Item</label>

            <select name="item_id" id="item_id" required>
                <?php while ($i = $items->fetch_assoc()): ?>
                    <option
                        value="<?= (int)$i["id"] ?>"
                        data-quantity="<?= (int)$i["quantity"] ?>"
                        <?= (isset($_POST["item_id"]) &&
                            (int)$_POST["item_id"] === (int)$i["id"])
                            ? "selected" : "" ?>
                    >
                        <?= htmlspecialchars($i["item_name"], ENT_QUOTES, "UTF-8") ?>
                        (Available: <?= (int)$i["quantity"] ?>)
                    </option>
                <?php endwhile; ?>
            </select>

            <label for="quantity">Quantity Released/Used</label>

            <input
                type="number"
                name="quantity"
                id="quantity"
                min="1"
                step="1"
                value="<?= htmlspecialchars($_POST["quantity"] ?? "", ENT_QUOTES, "UTF-8") ?>"
                required
            >

            <div id="stockWarning" class="stockout-warning" role="alert">
                Not enough stock available.
            </div>

            <label for="purpose">Purpose</label>

            <input
                type="text"
                name="purpose"
                id="purpose"
                placeholder="e.g. Patient use, clinic use"
                value="<?= htmlspecialchars($_POST["purpose"] ?? "", ENT_QUOTES, "UTF-8") ?>"
                required
            >

            <div class="actions">
                <button type="submit" class="btn primary">
                    Record Stock Out
                </button>

                <a class="btn" href="inventory.php">Cancel</a>
            </div>

        </form>
    </section>
</main>

<script nonce="<?= e(csp_nonce()) ?>">
    const itemSelect = document.getElementById("item_id");
    const quantityInput = document.getElementById("quantity");
    const stockWarning = document.getElementById("stockWarning");
    const stockOutForm = document.getElementById("stockOutForm");

    function validateStockOut() {
        const selectedOption =
            itemSelect.options[itemSelect.selectedIndex];

        const available = Number(
            selectedOption?.dataset.quantity ?? 0
        );

        const value = quantityInput.value;
        const requested = Number(value);

        const hasValue = value.trim() !== "";

        const insufficientStock =
            hasValue && requested > available;

        const invalidQuantity =
            hasValue &&
            (!Number.isInteger(requested) || requested <= 0);

        const invalid = insufficientStock || invalidQuantity;

        quantityInput.classList.toggle(
            "stockout-invalid",
            invalid
        );

        quantityInput.classList.toggle(
            "stockout-valid",
            !invalid
        );

        stockWarning.classList.toggle(
            "show",
            insufficientStock
        );

        if (insufficientStock) {
            stockWarning.textContent =
                "Not enough stock available! Current stock: "
                + available
                + ". You entered: "
                + requested
                + ".";
        } else if (invalidQuantity && hasValue) {
            stockWarning.textContent =
                "Please enter a quantity greater than zero.";
            stockWarning.classList.add("show");
        }
    }

    itemSelect.addEventListener("change", validateStockOut);
    quantityInput.addEventListener("input", validateStockOut);

    stockOutForm.addEventListener("submit", function(event) {
        validateStockOut();

        const selectedOption =
            itemSelect.options[itemSelect.selectedIndex];

        const available = Number(
            selectedOption?.dataset.quantity ?? 0
        );

        const requested = Number(quantityInput.value);

        if (
            quantityInput.value.trim() === "" ||
            !Number.isInteger(requested) ||
            requested <= 0 ||
            requested > available
        ) {
            event.preventDefault();
            quantityInput.focus();
        }
    });

    validateStockOut();
</script>

</body>
</html>
