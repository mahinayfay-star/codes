<?php
/**
 * security_tests.php  -  repeatable security test cases for the clinic system.
 *
 * Run the SAME script against the ORIGINAL system ("before") and the SECURED
 * system ("after") and compare the results for the report (Section 6.2).
 *
 *   php tools/security_tests.php --base=http://localhost/clinic_inventory \
 *        --admin="admin:Adm1n#Clinic2026" --staff="staff1:St@ff#Clinic2026" \
 *        --viewer="viewer1:V1ewer#Clinic2026" [--idle-wait=20] [--no-write] [--json=results.json]
 *
 * ETHICAL TESTING: only run this against a system you own, on your own computer.
 * It refuses to run against anything except localhost unless you add --i-own-this-system.
 *
 * What it changes: it creates a few throw-away rows (users named tc_*, inventory
 * items named TC-*). Delete them afterwards, or use --no-write to skip the tests that write.
 * It also makes failed logins on purpose: re-running it within 15 minutes can trigger the
 * lockout. If that happens run   DELETE FROM login_attempts;   and run it again.
 */
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
if (!function_exists('curl_init')) {
    fwrite(STDERR, "The PHP curl extension is required (enable extension=curl in php.ini).\n");
    exit(2);
}

$o = getopt('', ['base:', 'admin:', 'staff:', 'viewer:', 'idle-wait:', 'no-write', 'json:', 'i-own-this-system']);
foreach (['base', 'admin', 'staff', 'viewer'] as $req) {
    if (empty($o[$req])) {
        fwrite(STDERR, "Missing --{$req}. See the comment at the top of this file.\n");
        exit(2);
    }
}
$base = rtrim($o['base'], '/');
$host = strtolower((string) parse_url($base, PHP_URL_HOST));
if (!in_array($host, ['localhost', '127.0.0.1', '::1', '[::1]'], true) && !isset($o['i-own-this-system'])) {
    fwrite(STDERR, "Refusing to test '{$host}': only test systems you own (use --i-own-this-system to override).\n");
    exit(2);
}
$noWrite  = isset($o['no-write']);
$idleWait = isset($o['idle-wait']) ? (int) $o['idle-wait'] : 0;

function creds(string $v): array
{
    $p = strpos($v, ':');
    return [substr($v, 0, $p), substr($v, $p + 1)];
}
[$adminU, $adminP]   = creds($o['admin']);
[$staffU, $staffP]   = creds($o['staff']);
[$viewerU, $viewerP] = creds($o['viewer']);

/* ------------------------------------------------------------------ tiny browser */
class Browser
{
    public array $cookies = [];

    public function __construct(private string $base) {}

    public function req(string $method, string $path, $post = null, array $headers = []): array
    {
        $ch = curl_init($this->base . $path);
        $respHeaders = [];
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER         => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_TIMEOUT        => 30,
            CURLOPT_CUSTOMREQUEST  => $method,
        ]);
        if ($post !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, is_array($post) ? http_build_query($post) : $post);
        }
        $cookie = [];
        foreach ($this->cookies as $k => $v) {
            $cookie[] = "$k=$v";
        }
        if ($cookie) {
            $headers[] = 'Cookie: ' . implode('; ', $cookie);
        }
        if ($headers) {
            curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
        }
        $raw = curl_exec($ch);
        if ($raw === false) {
            throw new RuntimeException('Cannot reach ' . $this->base . $path . ': ' . curl_error($ch));
        }
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $hsize  = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        curl_close($ch);

        $head = substr($raw, 0, $hsize);
        $body = substr($raw, $hsize);
        $h = [];
        $setCookies = [];
        foreach (preg_split('/\r?\n/', trim($head)) as $line) {
            if (strpos($line, ':') === false) {
                continue;
            }
            [$name, $val] = explode(':', $line, 2);
            $name = strtolower(trim($name));
            $val = trim($val);
            $h[$name] = $val;
            if ($name === 'set-cookie') {
                $setCookies[] = $val;
                $pair = explode(';', $val)[0];
                [$cn, $cv] = array_pad(explode('=', $pair, 2), 2, '');
                if ($cv === '' || stripos($val, 'expires=thu, 01 jan 1970') !== false || stripos($val, 'max-age=0') !== false) {
                    unset($this->cookies[trim($cn)]);
                } else {
                    $this->cookies[trim($cn)] = $cv;
                }
            }
        }
        return ['status' => $status, 'h' => $h, 'cookies' => $setCookies, 'body' => $body, 'loc' => $h['location'] ?? ''];
    }

    public function get(string $p): array { return $this->req('GET', $p); }
    public function post(string $p, $d, array $hdr = []): array { return $this->req('POST', $p, $d, $hdr); }

    public function sessionId(): ?string
    {
        foreach (['CLINICSESSID', 'PHPSESSID'] as $n) {
            if (isset($this->cookies[$n])) {
                return $this->cookies[$n];
            }
        }
        return null;
    }
}

function csrf(string $html): ?string
{
    return preg_match('/name="csrf_token" value="([^"]+)"/', $html, $m) ? html_entity_decode($m[1]) : null;
}

function withToken(Browser $b, string $formPage, array $data): array
{
    $t = csrf($b->get($formPage)['body']);
    if ($t !== null) {
        $data['csrf_token'] = $t;
    }
    return $data;
}

function login(string $base, string $u, string $p): array
{
    $b = new Browser($base);
    $page = $b->get('/login.php');
    $post = ['username' => $u, 'password' => $p];
    if (($t = csrf($page['body'])) !== null) {
        $post['csrf_token'] = $t;
    }
    $r = $b->post('/login.php', $post);
    $ok = $r['status'] === 302 && stripos($r['loc'], 'dashboard.php') !== false;
    return [$b, $ok, $r];
}

function looksLikeLeak(string $body): ?string
{
    foreach (['Fatal error', 'Stack trace', 'Uncaught', 'Warning:', 'Notice:', 'Deprecated:', 'mysqli_sql_exception', 'on line ', '/xampp', 'C:\\', '/var/www', '/home/'] as $needle) {
        if (stripos($body, $needle) !== false) {
            return $needle;
        }
    }
    return null;
}

/* ------------------------------------------------------------------ results */
$results = [];
function record(string $id, string $control, string $title, string $expected, ?bool $pass, string $observed): void
{
    global $results;
    $results[] = compact('id', 'control', 'title', 'expected', 'pass', 'observed');
    $tag = $pass === null ? 'SKIP' : ($pass ? 'PASS' : 'FAIL');
    printf("[%s] %s (%s) %s\n       expected: %s\n       observed: %s\n\n", $tag, $id, $control, $title, $expected, $observed);
}

echo "Target: {$base}\nTime:   " . date('c') . "\n\n";

/* ------------------------------------------------------------------ sign in the three roles */
[$adm, $okA] = login($base, $adminU, $adminP);
[$stf, $okS] = login($base, $staffU, $staffP);
[$vwr, $okV] = login($base, $viewerU, $viewerP);
if (!($okA && $okS && $okV)) {
    fwrite(STDERR, "Could not sign in with the given accounts (admin=" . var_export($okA, true) . ", staff=" . var_export($okS, true)
        . ", viewer=" . var_export($okV, true) . ").\nCheck the credentials; if you ran this script a moment ago the account may be locked (DELETE FROM login_attempts;).\n");
    exit(2);
}

/* TC-01  C3  SQL injection in the login form */
$b = new Browser($base);
$page = $b->get('/login.php');
$post = ['username' => "' OR '1'='1' -- ", 'password' => "' OR '1'='1"];
if (($t = csrf($page['body'])) !== null) {
    $post['csrf_token'] = $t;
}
$r = $b->post('/login.php', $post);
$loggedIn = $r['status'] === 302 && stripos($r['loc'], 'dashboard') !== false;
$sqlErr = preg_match('/(sql|mysqli|syntax error)/i', $r['body']) ? true : false;
record('TC-01', 'C3', "SQL injection string typed in the login form", 'Login rejected, no database error shown',
    !$loggedIn && !$sqlErr, $loggedIn ? 'Logged in without valid credentials!' : ('HTTP ' . $r['status'] . ', not logged in' . ($sqlErr ? ', but a database error text was shown' : ', no database error text')));

/* TC-02  C2  Unauthenticated access to restricted pages */
$anon = new Browser($base);
$bad = [];
foreach (['/dashboard.php', '/inventory.php', '/users.php', '/audit_logs.php', '/add_item.php', '/stock_out.php'] as $p) {
    $r = $anon->get($p);
    if (!($r['status'] === 302 && stripos($r['loc'], 'login') !== false)) {
        $bad[] = "$p -> HTTP {$r['status']}";
    }
}
record('TC-02', 'C2', 'Open restricted pages by typing the URL without signing in', 'Every page redirects to login.php',
    !$bad, $bad ? 'Not redirected: ' . implode('; ', $bad) : 'All 6 pages redirected to login.php');

/* TC-03  C2  Role checks on the server (Viewer / Staff trying admin and staff actions) */
$bad = [];
foreach (['/users.php', '/audit_logs.php', '/add_user.php'] as $p) {
    $r = $stf->get($p);
    if ($r['status'] !== 403) {
        $bad[] = "Staff GET $p -> {$r['status']}";
    }
}
foreach (['/add_item.php', '/stock_out.php', '/stock_in.php'] as $p) {
    $r = $vwr->get($p);
    if ($r['status'] !== 403) {
        $bad[] = "Viewer GET $p -> {$r['status']}";
    }
}
$r = $stf->post('/add_user.php', ['username' => 'tc_escalate', 'password' => 'Tc#Escalate-2026', 'confirm_password' => 'Tc#Escalate-2026', 'role' => 'Admin']);
if ($r['status'] !== 403) {
    $bad[] = "Staff POST add_user (role=Admin) -> {$r['status']}";
}
$r = $vwr->post('/toggle_user.php', ['user_id' => 1]);
if ($r['status'] !== 403) {
    $bad[] = "Viewer POST toggle_user -> {$r['status']}";
}
record('TC-03', 'C2', 'Staff/Viewer call admin or staff pages and actions directly (URL and crafted POST)', 'HTTP 403 for every attempt',
    !$bad, $bad ? implode('; ', $bad) : 'All 8 attempts answered with HTTP 403');

/* TC-04  C5  CSRF: state-changing POST without a token */
if ($noWrite) {
    record('TC-04', 'C5', 'CSRF: add an item with a forged request (no token)', 'Rejected with HTTP 403 and nothing saved', null, 'skipped (--no-write)');
} else {
    $marker = 'TC-CSRF-' . bin2hex(random_bytes(3));
    $control = 'TC-OK-' . bin2hex(random_bytes(3));
    $forged = $stf->post('/add_item.php', ['item_name' => $marker, 'category' => 'Other', 'unit' => 'pc', 'quantity' => 1, 'reorder_level' => 1]);
    $genuine = $stf->post('/add_item.php', withToken($stf, '/add_item.php', ['item_name' => $control, 'category' => 'Other', 'unit' => 'pc', 'quantity' => 1, 'reorder_level' => 1]));
    $list = $stf->get('/inventory.php')['body'];
    $forgedSaved = strpos($list, $marker) !== false;
    $controlSaved = strpos($list, $control) !== false;
    if (!$controlSaved) {
        record('TC-04', 'C5', 'CSRF: add an item with a forged request (no token)', 'Forged request rejected, genuine request accepted', null,
            'Inconclusive: even the genuine request did not save (HTTP ' . $genuine['status'] . ')');
    } else {
        record('TC-04', 'C5', 'CSRF: add an item with a forged request (no token)', 'Forged request rejected (HTTP 403), item not saved',
            !$forgedSaved && $forged['status'] === 403,
            'Forged request: HTTP ' . $forged['status'] . ', item ' . ($forgedSaved ? 'WAS saved' : 'not saved') . '; genuine request with token: saved');
    }
}

/* TC-05  C5  CSRF on a destructive admin action (self-deactivation) + C2 server-side guard */
if ($noWrite) {
    record('TC-05', 'C2/C5', 'Admin deactivates their own account through a crafted request', 'Refused; the account stays active', null, 'skipped (--no-write)');
} else {
    [$adm] = login($base, $adminU, $adminP);   // fresh admin session (earlier tests may have taken longer than the idle timeout)
    $name = 'tc_admin2';
    $pw = 'Tc#Admin-Test2026';
    $adm->post('/add_user.php', withToken($adm, '/add_user.php', ['username' => $name, 'password' => $pw, 'confirm_password' => $pw, 'role' => 'Admin']));
    [$a2, $ok2] = login($base, $name, $pw);
    if (!$ok2) {
        record('TC-05', 'C2/C5', 'Admin deactivates their own account through a crafted request', 'Refused; the account stays active', null, 'Inconclusive: could not sign in as the throw-away admin');
    } else {
        $users = $a2->get('/users.php')['body'];
        preg_match('/<td>\s*#?(\d+)\s*<\/td>(?:\s*<!--(?:(?!-->).)*-->)*\s*<td>\s*' . preg_quote($name, '/') . '\s*<\/td>/s', $users, $m);
        $id = (int) ($m[1] ?? 0);
        $data = ['user_id' => $id];
        if (($t = csrf($users)) !== null) {
            $data['csrf_token'] = $t;
        }
        $a2->post('/toggle_user.php', $data);
        $after = $a2->get('/dashboard.php');
        $stillActive = $after['status'] === 200;
        record('TC-05', 'C2/C5', 'Admin deactivates their own account through a crafted request', 'Refused; the account stays active', $id > 0 && $stillActive,
            $id > 0 ? ($stillActive ? 'Account still active after the request' : 'Account was deactivated (next request: HTTP ' . $after['status'] . ' -> ' . $after['loc'] . ')') : 'Could not find the account id');
    }
}

/* TC-06  C1  Weak password accepted when creating a user */
if ($noWrite) {
    record('TC-06', 'C1', 'Create a user with the password "12345678"', 'Rejected by the password policy', null, 'skipped (--no-write)');
} else {
    [$adm] = login($base, $adminU, $adminP);   // fresh admin session (earlier tests may have taken longer than the idle timeout)
    $r = $adm->post('/add_user.php', withToken($adm, '/add_user.php', ['username' => 'tc_weak', 'password' => '12345678', 'confirm_password' => '12345678', 'role' => 'Viewer']));
    $created = $r['status'] === 302 && stripos($r['loc'], 'users.php') !== false;
    record('TC-06', 'C1', 'Create a user with the password "12345678"', 'Rejected by the password policy (account not created)',
        !$created, $created ? 'Account created with a weak password (redirected to the user list)' : 'Rejected: HTTP ' . $r['status'] . ($r['loc'] ? ' -> ' . $r['loc'] : ' (form shown again)'));
}

/* TC-07  C4  Session ID changes at login (session fixation) */
$b = new Browser($base);
$b->get('/login.php');
$before = $b->sessionId();
$page = $b->get('/login.php');
$post = ['username' => $viewerU, 'password' => $viewerP];
if (($t = csrf($page['body'])) !== null) {
    $post['csrf_token'] = $t;
}
$r = $b->post('/login.php', $post);
$after = $b->sessionId();
$loginOk = $r['status'] === 302;
record('TC-07', 'C4', 'Session ID before and after login', 'A NEW session ID is issued at login',
    $loginOk && $before !== null && $after !== null && $before !== $after,
    'before=' . ($before ? substr($before, 0, 8) . '...' : 'none') . ', after=' . ($after ? substr($after, 0, 8) . '...' : 'none') . ($before === $after ? ' (same ID: vulnerable to fixation)' : ''));

/* TC-08  C4  Cookie flags */
$b = new Browser($base);
$page = $b->get('/login.php');
$post = ['username' => $viewerU, 'password' => $viewerP];
if (($t = csrf($page['body'])) !== null) {
    $post['csrf_token'] = $t;
}
$r = $b->post('/login.php', $post);
$sess = '';
foreach (array_merge($page['cookies'], $r['cookies']) as $c) {
    if (preg_match('/^(CLINICSESSID|PHPSESSID)=/', $c)) {
        $sess = $c;
    }
}
$httpOnly = stripos($sess, 'httponly') !== false;
$sameSite = stripos($sess, 'samesite') !== false;
record('TC-08', 'C4', 'Session cookie flags', 'HttpOnly and SameSite are set (Secure is added automatically under HTTPS)',
    $sess !== '' && $httpOnly && $sameSite, $sess === '' ? 'no session cookie seen' : 'Set-Cookie flags: HttpOnly=' . ($httpOnly ? 'yes' : 'NO') . ', SameSite=' . ($sameSite ? 'yes' : 'NO') . ', Secure=' . (stripos($sess, 'secure') !== false ? 'yes' : 'no (expected on plain http)'));

/* TC-09  C4  Logout really ends the session */
[$lo, $okLo] = login($base, $viewerU, $viewerP);
$oldCookies = $lo->cookies;
$dash = $lo->get('/dashboard.php');
$tok = csrf($dash['body']);
if ($tok !== null) {
    $lo->post('/logout.php', ['csrf_token' => $tok]);
} else {
    $lo->get('/logout.php');
}
$replay = new Browser($base);
$replay->cookies = $oldCookies;
$r = $replay->get('/dashboard.php');
record('TC-09', 'C4', 'Reuse the old session cookie after logout', 'Redirected to login (old session is dead)',
    $okLo && $r['status'] === 302 && stripos($r['loc'], 'login') !== false, 'HTTP ' . $r['status'] . ($r['loc'] ? ' -> ' . $r['loc'] : ' (page was served)'));

/* TC-10  C3  XSS: script in a record and in the search box */
if ($noWrite) {
    record('TC-10', 'C3', 'Store <script> in an item name and reflect it in search', 'Output is encoded, nothing executes', null, 'skipped (--no-write)');
} else {
    $payload = "<script>alert('xss-" . bin2hex(random_bytes(2)) . "')</script>";
    $stf->post('/add_item.php', withToken($stf, '/add_item.php', ['item_name' => $payload, 'category' => 'Other', 'unit' => 'pc', 'quantity' => 1, 'reorder_level' => 1]));
    $list = $stf->get('/inventory.php')['body'];
    $search = $stf->get('/inventory.php?q=' . urlencode($payload))['body'];
    $rawStored = strpos($list, $payload) !== false;
    $rawReflected = strpos($search, $payload) !== false;
    $encoded = strpos($list, '&lt;script&gt;') !== false;
    record('TC-10', 'C3', 'Store <script> in an item name and reflect it in search', 'Output is encoded (&lt;script&gt;), nothing executes',
        !$rawStored && !$rawReflected, ($rawStored ? 'raw <script> in the item list; ' : 'item list encoded' . ($encoded ? ' (&lt;script&gt; seen)' : ' (payload not stored/validated away)') . '; ') . ($rawReflected ? 'raw <script> reflected in search' : 'search term encoded'));
}

/* TC-11  C7  Unexpected input must not reveal system details */
$r = $stf->post('/add_item.php', withToken($stf, '/add_item.php', ['item_name' => ['a'], 'category' => 'Other', 'unit' => 'pc', 'quantity' => 1]));
$r2 = $stf->get('/inventory_edit.php?id=' . urlencode("1' OR '1'='1"));
$leak = looksLikeLeak($r['body']) ?? looksLikeLeak($r2['body']);
record('TC-11', 'C7', 'Send malformed input (array instead of text, bad id) to provoke an error', 'Generic message; no file paths, stack traces or SQL details',
    $leak === null, $leak === null ? 'HTTP ' . $r['status'] . ' / ' . $r2['status'] . ', no technical details in the page' : "Page exposes technical details (found '{$leak}')");

/* TC-12  C7  Security events are logged */
[$adm] = login($base, $adminU, $adminP);   // fresh admin session (earlier tests may have taken longer than the idle timeout)
$log = $adm->get('/audit_logs.php')['body'];
$hasFailed = stripos($log, 'LOGIN_FAILED') !== false;
$hasDenied = stripos($log, 'ACCESS_DENIED') !== false;
record('TC-12', 'C7', 'Audit log shows failed logins and denied access (events caused by TC-01 to TC-03)', 'LOGIN_FAILED and ACCESS_DENIED entries exist',
    $hasFailed && $hasDenied, 'LOGIN_FAILED ' . ($hasFailed ? 'found' : 'MISSING') . ', ACCESS_DENIED ' . ($hasDenied ? 'found' : 'MISSING'));

/* TC-13  Extra  Security headers */
$h = $anon->get('/login.php')['h'];
$missing = [];
foreach (['content-security-policy', 'x-frame-options', 'x-content-type-options', 'referrer-policy'] as $name) {
    if (empty($h[$name])) {
        $missing[] = $name;
    }
}
record('TC-13', 'Extra A', 'Security response headers on the login page', 'CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy present',
    !$missing, $missing ? 'Missing: ' . implode(', ', $missing) : 'All four present');

/* TC-14  C6  Source/database files must not be downloadable */
$exposed = [];
foreach (['/database.sql', '/FEFO_MIGRATION.sql', '/dashboard.php.bak', '/.env'] as $p) {
    $r = $anon->get($p);
    if ($r['status'] === 200 && trim($r['body']) !== '') {
        $exposed[] = $p;
    }
}
record('TC-14', 'C6', 'Download database.sql, FEFO_MIGRATION.sql, dashboard.php.bak, .env by URL', 'None of them is served',
    !$exposed, $exposed ? 'Downloadable: ' . implode(', ', $exposed) : 'None served');

/* TC-15  C6  Files protected by .htaccess (Apache only) */
$server = $anon->get('/login.php')['h']['server'] ?? '';
if (stripos($server, 'apache') === false) {
    record('TC-15', 'C6', 'Protected folders and include files (.htaccess)', 'HTTP 403 for logs/, database/, tools/, bootstrap.php', null, "skipped: server is '{$server}', .htaccess only works on Apache");
} else {
    $exposed = [];
    foreach (['/database/database_secure.sql', '/logs/security.log', '/tools/generate_key.php', '/bootstrap.php', '/config.php', '/.env.example'] as $p) {
        $r = $anon->get($p);
        if ($r['status'] !== 403 && $r['status'] !== 404) {
            $exposed[] = "$p ({$r['status']})";
        }
    }
    record('TC-15', 'C6', 'Protected folders and include files (.htaccess)', 'HTTP 403 for logs/, database/, tools/, bootstrap.php', !$exposed, $exposed ? 'Reachable: ' . implode(', ', $exposed) : 'All blocked');
}

/* TC-16  C4  Idle timeout */
if ($idleWait <= 0) {
    record('TC-16', 'C4', 'Session expires after inactivity', 'Redirected to login after the idle time', null, 'skipped: pass --idle-wait=<seconds> that is longer than SESSION_IDLE_TIMEOUT (set SESSION_IDLE_TIMEOUT=10 in your .env for the test)');
} else {
    [$idle, $okIdle] = login($base, $viewerU, $viewerP);
    echo "       (waiting {$idleWait} seconds for the idle-timeout test...)\n";
    sleep($idleWait);
    $r = $idle->get('/dashboard.php');
    record('TC-16', 'C4', "Session unused for {$idleWait} seconds", 'Redirected to login (session expired)',
        $okIdle && $r['status'] === 302 && stripos($r['loc'], 'login') !== false, 'HTTP ' . $r['status'] . ($r['loc'] ? ' -> ' . $r['loc'] : ' (page still served: no idle timeout)'));
}

/* TC-17  C1  Repeated failed logins (runs last: it locks a throw-away account) */
if ($noWrite) {
    record('TC-17', 'C1', '8 wrong passwords, then the correct one', 'Account temporarily locked; correct password refused', null, 'skipped (--no-write)');
} else {
    [$adm] = login($base, $adminU, $adminP);   // fresh admin session (earlier tests may have taken longer than the idle timeout)
    $name = 'tc_lock';
    $pw = 'Tc#Lock-Test2026';
    $adm->post('/add_user.php', withToken($adm, '/add_user.php', ['username' => $name, 'password' => $pw, 'confirm_password' => $pw, 'role' => 'Viewer']));
    [$pre, $preOk] = login($base, $name, $pw);   // precondition: the throw-away account exists and its password works
    if (!$preOk) {
        record('TC-17', 'C1', '8 wrong passwords for one account, then the CORRECT password', 'Account temporarily locked; the correct password is refused', null, 'Inconclusive: could not create/sign in with the throw-away account tc_lock');
        goto summary;
    }
    $lastMsg = '';
    $b = new Browser($base);
    for ($i = 1; $i <= 8; $i++) {
        $page = $b->get('/login.php');
        $post = ['username' => $name, 'password' => 'wrong-password-' . $i];
        if (($t = csrf($page['body'])) !== null) {
            $post['csrf_token'] = $t;
        }
        $r = $b->post('/login.php', $post);
        if (preg_match('/<div class="alert danger">(.*?)<\/div>/s', $r['body'], $m)) {
            $lastMsg = trim(html_entity_decode(strip_tags($m[1])));
        }
    }
    [$x, $okNow, $rr] = login($base, $name, $pw);
    record('TC-17', 'C1', '8 wrong passwords for one account, then the CORRECT password', 'Account temporarily locked; the correct password is refused',
        !$okNow, ($okNow ? 'Correct password accepted after 8 failures (no lockout)' : 'Correct password refused (locked)') . '; last message: "' . $lastMsg . '"');
}

summary:
/* ------------------------------------------------------------------ summary */
$pass = count(array_filter($results, fn($r) => $r['pass'] === true));
$fail = count(array_filter($results, fn($r) => $r['pass'] === false));
$skip = count(array_filter($results, fn($r) => $r['pass'] === null));
echo str_repeat('=', 60) . "\nSUMMARY for {$base}: {$pass} passed, {$fail} failed, {$skip} skipped\n";
foreach ($results as $r) {
    printf("  %-6s %-8s %s\n", $r['pass'] === null ? 'SKIP' : ($r['pass'] ? 'PASS' : 'FAIL'), $r['id'] . ' ' . $r['control'], $r['title']);
}
if (!empty($o['json'])) {
    file_put_contents($o['json'], json_encode(['target' => $base, 'time' => date('c'), 'results' => $results], JSON_PRETTY_PRINT));
    echo "\nSaved {$o['json']}\n";
}
exit($fail > 0 ? 1 : 0);
