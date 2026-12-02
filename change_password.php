<?php

/**
 * change_password.php
 *   C1 password policy + bcrypt   C2 status re-checked on every request
 *   C5 CSRF token                 C4 session destroyed after the change
 */
require_once __DIR__ . "/auth.php";
requireRole(["Admin", "Staff", "Viewer"]);

$message = "";
$messageType = "";

$userId = $_SESSION["user"]["id"];

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    csrf_require();

    $currentPassword = post_raw("current_password");
    $newPassword = post_raw("new_password");
    $confirmPassword = post_raw("confirm_password");
    $username = (string) ($_SESSION["user"]["username"] ?? "");

    if ($currentPassword === "" || $newPassword === "" || $confirmPassword === "") {
        $message = "Please fill in all fields.";
        $messageType = "error";

    } elseif ($newPassword !== $confirmPassword) {
        $message = "New password and confirmation password do not match.";
        $messageType = "error";

    } elseif (($policy = password_policy_message($newPassword, $username)) !== "") {
        $message = $policy;
        $messageType = "error";

    } elseif ($currentPassword === $newPassword) {
        $message = "New password must be different from your current password.";
        $messageType = "error";

    } else {
        $stmt = $connections->prepare("SELECT password FROM users WHERE id = ?");
        $stmt->bind_param("i", $userId);
        $stmt->execute();
        $user = $stmt->get_result()->fetch_assoc();
        $stmt->close();

        if (!$user || !password_verify($currentPassword, $user["password"])) {
            security_log("PASSWORD_CHANGE_FAILED", "Wrong current password entered");
            $message = "Current password is incorrect.";
            $messageType = "error";

        } else {
            $hashedPassword = hash_password($newPassword);
            $update = $connections->prepare("UPDATE users SET password = ? WHERE id = ?");
            $update->bind_param("si", $hashedPassword, $userId);
            $update->execute();
            $update->close();

            security_log("PASSWORD_CHANGE", "User changed their password");

            // C4: end the session; the user must sign in again with the new password
            destroy_session();
            header("Location: login.php?password_changed=1");
            exit;
        }
    }
}
?>

<!DOCTYPE html>
<html>

<head>

    <title>Change Password - USAT Clinic</title>

    <link rel="stylesheet" href="style.css">

    <style>

        .password-page {
            max-width: 520px;
            margin: 50px auto;
        }

        .password-card {
            background: rgba(255, 255, 255, 0.96);
            padding: 35px;
            border-radius: 16px;
            box-shadow: 0 10px 30px rgba(0, 0, 0, 0.10);
            border: 1px solid #e5e7eb;
        }

        .password-card h2 {
            margin-top: 0;
            margin-bottom: 8px;
            color: #123b6d;
        }

        .password-description {
            color: #6c757d;
            font-size: 14px;
            margin-bottom: 25px;
        }

        .password-card label {
            display: block;
            margin-top: 16px;
            margin-bottom: 7px;
            font-weight: 600;
            color: #344054;
        }

        .password-card input {
            width: 100%;
            box-sizing: border-box;
            padding: 12px 14px;
            border: 1px solid #d0d5dd;
            border-radius: 9px;
            font-size: 14px;
            outline: none;
            transition: 0.2s ease;
        }

        .password-card input:focus {
            border-color: #0d6efd;
            box-shadow: 0 0 0 3px rgba(13, 110, 253, 0.10);
        }

        .password-btn {
            width: 100%;
            margin-top: 25px;
            padding: 13px;
            border: none;
            border-radius: 9px;
            background: linear-gradient(135deg, #0d6efd, #004aad);
            color: white;
            font-size: 15px;
            font-weight: 700;
            cursor: pointer;
            transition: all 0.2s ease;
        }

        .password-btn:hover {
            background: linear-gradient(135deg, #004aad, #003580);
            transform: translateY(-1px);
            box-shadow: 0 6px 15px rgba(0, 74, 173, 0.25);
        }

        .message {
            padding: 12px 15px;
            border-radius: 8px;
            margin-bottom: 20px;
            font-size: 14px;
            font-weight: 600;
        }

        .message.success {
            background: #eaf7ef;
            color: #146c43;
            border: 1px solid #b7e4c7;
        }

        .message.error {
            background: #fff1f1;
            color: #a61e1e;
            border: 1px solid #f0b5b5;
        }

        .password-note {
            margin-top: 18px;
            font-size: 13px;
            color: #6c757d;
            line-height: 1.5;
        }


        .password-wrap { position: relative; width: 100%; }
        .password-wrap input { padding-right: 52px !important; }
        .password-toggle { position: absolute; right: 8px; top: 50%; transform: translateY(-50%); width: 38px; height: 38px; border: 0; border-radius: 8px; background: transparent; color: #667085; cursor: pointer; font-size: 18px; line-height: 1; }
        .password-toggle:hover { background: rgba(13,110,253,.08); color: #0d6efd; }
        .password-toggle:focus-visible { outline: 2px solid #0d6efd; outline-offset: 2px; }
        .field-error { display:none; margin-top:6px; color:#dc3545; font-size:13px; font-weight:600; }
        .field-error.show { display:block; }
        .password-card input.is-invalid { border:2px solid #dc3545 !important; background:#fff8f8; }
        html.dark-mode .password-card { background:#101b2d; border-color:#263a55; }
        html.dark-mode .password-card h2 { color:#edf5ff; }
        html.dark-mode .password-description, html.dark-mode .password-note { color:#9aacc2; }
        html.dark-mode .password-card label { color:#edf5ff; }
        html.dark-mode .password-card input { background:#0d1929; color:#edf5ff; border-color:#314963; }
        html.dark-mode .password-card input::placeholder { color:#71859d; }

    </style>

</head>

<body>

<?php require_once "nav.php"; ?>

<div class="password-page">

    <div class="password-card">

        <h2>Change Password</h2>

        <p class="password-description">
            Update your account password securely.
        </p>
        <p class="password-description">Use at least 10 characters with upper and lower case letters, a number and a symbol.</p>

        <?php if ($message !== ""): ?>

            <div class="message <?php echo e($messageType); ?>">

                <?php echo e($message); ?>

            </div>

        <?php endif; ?>

        <form method="POST">

            <?= csrf_field() ?>

            <label for="current_password">
                Current Password
            </label>

            <div class="password-wrap">
                <input type="password" id="current_password" name="current_password" placeholder="Enter your current password" autocomplete="current-password" required>
                <button type="button" class="password-toggle" data-target="current_password" aria-label="Show current password" title="Show password">👁</button>
            </div>
            <div class="field-error" id="current_error"></div>

            <label for="new_password">
                New Password
            </label>

            <div class="password-wrap">
                <input type="password" id="new_password" name="new_password" placeholder="Enter your new password" autocomplete="new-password" minlength="10" maxlength="72" required>
                <button type="button" class="password-toggle" data-target="new_password" aria-label="Show new password" title="Show password">👁</button>
            </div>
            <div class="field-error" id="new_error"></div>

            <label for="confirm_password">
                Confirm New Password
            </label>

            <div class="password-wrap">
                <input type="password" id="confirm_password" name="confirm_password" placeholder="Re-enter your new password" autocomplete="new-password" minlength="10" maxlength="72" required>
                <button type="button" class="password-toggle" data-target="confirm_password" aria-label="Show confirmation password" title="Show password">👁</button>
            </div>
            <div class="field-error" id="confirm_error"></div>

            <button
                type="submit"
                class="password-btn"
            >
                Change Password
            </button>

        </form>

        <?php if (($_SESSION["user"]["role"] ?? "") !== "Admin"): ?>
        <div class="password-note">
            For security, your new password must contain at least
            8 characters. Your password is securely hashed before
            being stored.
        </div>
        <?php endif; ?>

    </div>

</div>


<script nonce="<?= e(csp_nonce()) ?>">
(function(){
    document.querySelectorAll('.password-toggle').forEach(function(btn){
        btn.addEventListener('click',function(){
            var input=document.getElementById(btn.dataset.target);
            var visible=input.type==='text';
            input.type=visible?'password':'text';
            btn.textContent=visible?'👁':'🙈';
            btn.setAttribute('aria-label', visible ? 'Show password' : 'Hide password');
            btn.setAttribute('title', visible ? 'Show password' : 'Hide password');
        });
    });
    var form=document.querySelector('form');
    var cur=document.getElementById('current_password');
    var nw=document.getElementById('new_password');
    var cf=document.getElementById('confirm_password');
    function showError(input,id,msg){ input.classList.add('is-invalid'); var e=document.getElementById(id); e.textContent='⚠ '+msg; e.classList.add('show'); }
    function clearError(input,id){ input.classList.remove('is-invalid'); var e=document.getElementById(id); e.textContent=''; e.classList.remove('show'); }
    function validate(){
        var ok=true; clearError(cur,'current_error'); clearError(nw,'new_error'); clearError(cf,'confirm_error');
        if(!cur.value){showError(cur,'current_error','Please enter your current password.');ok=false;}
        if(!nw.value){showError(nw,'new_error','Please enter a new password.');ok=false;} else if(nw.value.length<10){showError(nw,'new_error','New password must be at least 10 characters.');ok=false;}
        if(!cf.value){showError(cf,'confirm_error','Please confirm your new password.');ok=false;} else if(nw.value!==cf.value){showError(cf,'confirm_error','New password and confirmation password do not match.');ok=false;}
        if(cur.value && nw.value && cur.value===nw.value){showError(nw,'new_error','New password must be different from your current password.');ok=false;}
        return ok;
    }
    [cur,nw,cf].forEach(function(input){input.addEventListener('input',validate);});
    if(form){form.addEventListener('submit',function(e){if(!validate()) e.preventDefault();});}
})();
</script>
</body>

</html>