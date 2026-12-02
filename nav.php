<?php $activePage = basename($_SERVER["PHP_SELF"] ?? ""); ?>
<aside class="sidebar" id="sidebar">
    <div class="sidebar-brand">
        <img src="usat_logo.png" alt="USAT Logo" class="sidebar-logo">
        <div>
            <div class="sidebar-title">USAT Clinic</div>
            <div class="sidebar-subtitle">Inventory Management</div>
        </div>
    </div>

    <div class="sidebar-user">
        <div class="user-avatar">●</div>
        <div class="sidebar-user-text">
            <strong><?= e($_SESSION["user"]["username"] ?? "User") ?></strong>
            <span><?= e($_SESSION["user"]["role"] ?? "") ?></span>
        </div>
    </div>

    <div class="sidebar-section">MAIN MENU</div>

    <nav class="sidebar-nav">
        <a href="dashboard.php" class="<?= $activePage === 'dashboard.php' ? 'active' : '' ?>" <?= $activePage === 'dashboard.php' ? 'aria-current="page"' : '' ?>><span class="nav-icon">⌂</span><span>Dashboard</span></a>
        <a href="inventory.php" class="<?= $activePage === 'inventory.php' ? 'active' : '' ?>" <?= $activePage === 'inventory.php' ? 'aria-current="page"' : '' ?>><span class="nav-icon">▦</span><span>Inventory</span></a>
        <a href="stock_in.php" class="<?= $activePage === 'stock_in.php' ? 'active' : '' ?>" <?= $activePage === 'stock_in.php' ? 'aria-current="page"' : '' ?>><span class="nav-icon">↓</span><span>Stock In</span></a>
        <a href="stock_out.php" class="<?= $activePage === 'stock_out.php' ? 'active' : '' ?>" <?= $activePage === 'stock_out.php' ? 'aria-current="page"' : '' ?>><span class="nav-icon">↑</span><span>Stock Out</span></a>

        <?php if (($_SESSION["user"]["role"] ?? "") === "Admin"): ?>
            <div class="sidebar-section">ADMINISTRATION</div>
            <a href="audit_logs.php" class="<?= $activePage === 'audit_logs.php' ? 'active' : '' ?>" <?= $activePage === 'audit_logs.php' ? 'aria-current="page"' : '' ?>><span class="nav-icon">◷</span><span>Audit Logs</span></a>
            <a href="users.php" class="<?= $activePage === 'users.php' ? 'active' : '' ?>" <?= $activePage === 'users.php' ? 'aria-current="page"' : '' ?>><span class="nav-icon">♙</span><span>User Management</span></a>
        <?php endif; ?>

        <div class="sidebar-section">ACCOUNT</div>
        <a href="change_password.php" class="<?= $activePage === 'change_password.php' ? 'active' : '' ?>" <?= $activePage === 'change_password.php' ? 'aria-current="page"' : '' ?>><span class="nav-icon">⌘</span><span>Change Password</span></a>
        <?php /* C4/C5: logout changes state, so it is a POST form with a CSRF token */ ?>
        <form method="POST" action="logout.php" class="logout-form">
            <?= csrf_field() ?>
            <button type="submit" class="sidebar-logout"><span class="nav-icon">↪</span><span>Logout</span></button>
        </form>
    </nav>

    <div class="sidebar-bottom">
        <button type="button" class="theme-toggle" id="themeToggle" aria-label="Toggle dark mode">
            <span class="theme-icon" id="themeIcon">☾</span>
            <span id="themeText">Dark Mode</span>
        </button>
        <div class="sidebar-footer">USAT Clinic Inventory System</div>
    </div>
</aside>

<script src="app.js" defer></script>
<script nonce="<?= e(csp_nonce()) ?>">
(function () {
    const saved = localStorage.getItem("usat-theme");
    if (saved === "dark") document.documentElement.classList.add("dark-mode");

    const toggle = document.getElementById("themeToggle");
    const icon = document.getElementById("themeIcon");
    const text = document.getElementById("themeText");

    function syncThemeButton() {
        const dark = document.documentElement.classList.contains("dark-mode");
        if (icon) icon.textContent = dark ? "☀" : "☾";
        if (text) text.textContent = dark ? "Light Mode" : "Dark Mode";
        if (toggle) toggle.setAttribute("aria-label", dark ? "Switch to light mode" : "Switch to dark mode");
    }

    syncThemeButton();

    if (toggle) {
        toggle.addEventListener("click", function () {
            document.documentElement.classList.toggle("dark-mode");
            const dark = document.documentElement.classList.contains("dark-mode");
            localStorage.setItem("usat-theme", dark ? "dark" : "light");
            syncThemeButton();
        });
    }
})();
</script>
