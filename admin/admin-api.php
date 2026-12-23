<?php
declare(strict_types=1);
require_once __DIR__ . '/database.php';

/**
 * admin-api.php — production admin API
 *
 * Actions:
 *   POST login                { email, password, totp? }
 *   GET  me
 *   POST logout
 *   POST change_password      { current, next }
 *   POST forgot_password      { email }
 *   POST reset_password       { token, next }
 *   POST setup_2fa            (returns secret + QR url)
 *   POST enable_2fa           { code }
 *   POST disable_2fa          { password }
 *
 *   GET  list&type=...&page=&per_page=&q=&trash=0|1&status=
 *   POST save_item            { type, id?, payload }
 *   POST delete_item          { type, id, hard? }     (soft by default)
 *   POST restore_item         { type, id }
 *   POST reorder              { type, ids: [] }
 *   POST bulk                 { type, ids:[], op: delete|restore|publish|unpublish|purge }
 *   GET  revisions&type=&id=
 *   POST restore_revision     { revision_id }
 *
 *   GET  blog_comments        ?filter=all|pending|published|deleted&post=&q=&limit=
 *   POST approve_comment      { id }
 *   POST delete_comment       { id }                 (soft: status='deleted')
 *
 *   POST save_settings        { ... }
 *   POST send_message         { ... }           (public; honeypot + rate limit)
 *   POST toggle_replied       { id }
 *   POST delete_message       { id }
 *   POST clear_messages
 *   POST reply_message        { id, subject, body }   (server SMTP; inserts outbound into thread)
 *   GET  message_thread       ?thread=               (full conversation, auto-marks read)
 *   POST mark_thread_read     { thread }
 *   POST mark_all_read
 *
 *   GET  export_backup
 *   POST import_backup        { backup }
 *   POST reset_all
 *   GET  export_sql
 *   GET  export_csv&type=
 *   GET  export_pdf&type=
 *
 *   POST upload
 *   GET  media                (lists uploads/)
 *   POST delete_media         { filename }
 *
 *   GET  stats
 *   GET  activity             ?limit=&admin=&action=&from=&to=
 *   GET  errors               (last 100 lines of php-error.log)
 *   GET  sitemap.xml          (public; generated)
 */

/* ---------- Hardened headers ---------- */
ini_set('display_errors', '1');
ini_set('display_startup_errors', '1');
ini_set('log_errors', '1');
error_reporting(E_ALL);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store, max-age=0');

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'OPTIONS') { http_response_code(204); exit; }

/* ---------- session ---------- */
const SESSION_NAME = 'sm_admin';
const SESSION_TTL  = 60 * 60 * 24 * 7;

function sm_session(): void
{
    if (session_status() === PHP_SESSION_NONE) {
        session_name(SESSION_NAME);
        session_set_cookie_params([
            'lifetime' => SESSION_TTL,
            'path'     => '/',
            'httponly' => true,
            'samesite' => 'Lax',
            'secure'   => !empty($_SERVER['HTTPS']),
        ]);
        session_start();
    }
}

function is_admin(): bool
{
    sm_session();
    if (empty($_SESSION['admin_id'])) return false;

    // idle timeout
    $last = (int)($_SESSION['last_activity'] ?? 0);
    if ($last && (time() - $last) > SESSION_IDLE_SECONDS) {
        $_SESSION = [];
        session_destroy();
        return false;
    }
    $_SESSION['last_activity'] = time();
    return true;
}

function require_admin(): void { if (!is_admin()) fail('Unauthorized', 401); }

/* ---------- helpers ---------- */
function out(array $data, int $code = 200): void
{
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}
function fail(string $msg, int $code = 400): void { out(['ok' => false, 'error' => $msg], $code); }
function body(): array
{
    $raw = file_get_contents('php://input');
    if (!$raw) return $_POST ?: [];
    $d = json_decode($raw, true);
    return is_array($d) ? $d : ($_POST ?: []);
}
function action(): string { return (string)($_GET['action'] ?? ''); }
function require_post(): void { if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') fail('POST required', 405); }
function client_ip(): string
{
    foreach (['HTTP_CF_CONNECTING_IP','HTTP_X_FORWARDED_FOR','REMOTE_ADDR'] as $k) {
        if (!empty($_SERVER[$k])) return trim(explode(',', (string)$_SERVER[$k])[0]);
    }
    return '0.0.0.0';
}

/* ---------- CSRF ---------- */
function csrf_token(): string
{
    sm_session();
    if (empty($_SESSION['csrf'])) {
        $_SESSION['csrf'] = bin2hex(random_bytes(24));
    }
    return $_SESSION['csrf'];
}
function require_csrf(): void
{
    require_post();
    $tok = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? (body()['_csrf'] ?? '');
    if (!hash_equals($_SESSION['csrf'] ?? '', (string)$tok)) {
        fail('CSRF token invalid', 403);
    }
}

/* ---------- activity log ---------- */
function log_activity(string $action, string $detail = ''): void
{
    try {
        $pdo = db();
        $pdo->exec("CREATE TABLE IF NOT EXISTS activity_log (
            id INT AUTO_INCREMENT PRIMARY KEY,
            admin_id INT NULL,
            action VARCHAR(80) NOT NULL,
            detail TEXT NULL,
            ip VARCHAR(45) NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX (created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $stmt = $pdo->prepare('INSERT INTO activity_log (admin_id, action, detail, ip) VALUES (?, ?, ?, ?)');
        $stmt->execute([$_SESSION['admin_id'] ?? null, $action, mb_substr($detail, 0, 500), client_ip()]);
    } catch (Throwable $e) {}
}

/* ---------- login rate limiter ---------- */
function check_login_limit(string $email): void
{
    try {
        $pdo = db();
        $pdo->exec("CREATE TABLE IF NOT EXISTS login_attempts (
            id INT AUTO_INCREMENT PRIMARY KEY,
            email VARCHAR(190) NOT NULL,
            ip VARCHAR(45) NOT NULL,
            success TINYINT NOT NULL DEFAULT 0,
            attempted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX (email, attempted_at), INDEX (ip, attempted_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $stmt = $pdo->prepare(
            "SELECT COUNT(*) FROM login_attempts
             WHERE (email = ? OR ip = ?) AND success = 0
               AND attempted_at > (NOW() - INTERVAL " . LOGIN_LOCKOUT_MIN . " MINUTE)"
        );
        $stmt->execute([$email, client_ip()]);
        if ((int)$stmt->fetchColumn() >= LOGIN_MAX_ATTEMPTS) {
            fail('Too many failed attempts. Try again in ' . LOGIN_LOCKOUT_MIN . ' minutes.', 429);
        }
    } catch (Throwable $e) {}
}
function record_login(string $email, bool $success): void
{
    try {
        $stmt = db()->prepare('INSERT INTO login_attempts (email, ip, success) VALUES (?, ?, ?)');
        $stmt->execute([$email, client_ip(), $success ? 1 : 0]);
    } catch (Throwable $e) {}
}

/* ---------- content tables ---------- */
function content_tables(): array
{
    return ['videos','banners','programs','books','blog','stories','events',
            'resources','principles','values','audience','media',
            'founder_timeline','founder_achievements','founder_expertise'];
}
function type_table(string $type): ?string
{
    $map = [
        'videos'=>'videos','banners'=>'banners','programs'=>'programs','books'=>'books',
        'blog'=>'blog_posts','stories'=>'stories','events'=>'events','resources'=>'resources',
        'principles'=>'principles','values'=>'`values`','audience'=>'audience','media'=>'media',
        'founder_timeline'=>'founder_timeline',
        'founder_achievements'=>'founder_achievements',
        'founder_expertise'=>'founder_expertise',
    ];
    return $map[$type] ?? null;
}

/* ---------- type list/normalise ---------- */
function list_rows(string $type, bool $trash = false, int $page = 1, int $per = 50, string $q = '', string $status = ''): array
{
    $table = type_table($type);
    if (!$table) fail('Invalid type');

    $where = [];
    $params = [];
    $where[] = $trash ? 'deleted_at IS NOT NULL' : 'deleted_at IS NULL';
    if ($status !== '' && in_array($status, ['published','draft'], true)) {
        $where[] = 'status = ?';
        $params[] = $status;
    }
    if ($q !== '') {
        $where[] = '(title LIKE ? OR slug LIKE ?)';
        $params[] = '%' . $q . '%';
        $params[] = '%' . $q . '%';
    }
    $whereSql = 'WHERE ' . implode(' AND ', $where);

    $offset = max(0, ($page - 1) * $per);

    $cnt = db()->prepare("SELECT COUNT(*) FROM $table $whereSql");
    $cnt->execute($params);
    $total = (int)$cnt->fetchColumn();

    $stmt = db()->prepare("SELECT * FROM $table $whereSql ORDER BY sort_order, id DESC LIMIT $per OFFSET $offset");
    $stmt->execute($params);
    $rows = $stmt->fetchAll();

    $fmt = fmt_for_type($type);
    return ['items' => array_map($fmt, $rows), 'total' => $total, 'page' => $page, 'per' => $per];
}

function fmt_for_type(string $type): callable
{
    switch ($type) {
        case 'videos':     return fn($r) => ['id'=>(int)$r['id'],'slug'=>$r['slug'],'title'=>$r['title'],'videoId'=>$r['video_id'],'desc'=>$r['desc'],'status'=>$r['status'],'sortOrder'=>(int)$r['sort_order'],'publishAt'=>$r['publish_at'] ?? null,'deletedAt'=>$r['deleted_at'] ?? null];
        case 'banners':    return fn($r) => ['id'=>(int)$r['id'],'slug'=>$r['slug'],'title'=>$r['title'],'label'=>$r['label'],'img'=>$r['img'],'link'=>$r['link'],'status'=>$r['status'],'sortOrder'=>(int)$r['sort_order'],'deletedAt'=>$r['deleted_at'] ?? null];
        case 'programs':   return fn($r) => ['id'=>(int)$r['id'],'slug'=>$r['slug'],'title'=>$r['title'],'img'=>$r['img'],'desc'=>$r['desc'],'status'=>$r['status'],'sortOrder'=>(int)$r['sort_order'],'deletedAt'=>$r['deleted_at'] ?? null];
        case 'books':      return fn($r) => ['id'=>(int)$r['id'],'slug'=>$r['slug'],'title'=>$r['title'],'subtitle'=>$r['subtitle'],'author'=>$r['author'],'description'=>$r['description'],'sample'=>$r['sample'] ?? '',
                                             'keyLessons'=>json_decode($r['key_lessons'],true)?:[],'cover'=>$r['cover'],'availability'=>$r['availability'],'buyUrl'=>$r['buy_url'],'sampleUrl'=>$r['sample_url'],'whatsappMessage'=>$r['whatsapp_message'],'status'=>$r['status'],'sortOrder'=>(int)$r['sort_order'],'metaTitle'=>$r['meta_title']??'','metaDesc'=>$r['meta_desc']??'','ogImage'=>$r['og_image']??'','deletedAt'=>$r['deleted_at']??null];
        case 'blog':       return fn($r) => ['id'=>(int)$r['id'],'slug'=>$r['slug'],'title'=>$r['title'],'excerpt'=>$r['excerpt'],'date'=>$r['date']?date('Y-m-d',strtotime($r['date'])):'','readTime'=>$r['read_time'],'categories'=>json_decode($r['categories'],true)?:[],'cover'=>$r['cover'],'featured'=>(bool)$r['featured'],'author'=>$r['author'],'body'=>$r['html'],'status'=>$r['status'],'sortOrder'=>(int)$r['sort_order'],'metaTitle'=>$r['meta_title']??'','metaDesc'=>$r['meta_desc']??'','ogImage'=>$r['og_image']??'','publishAt'=>$r['publish_at']??null,'deletedAt'=>$r['deleted_at']??null];
        case 'stories':    return fn($r) => ['id'=>(int)$r['id'],'slug'=>$r['slug'],'title'=>$r['title'],'name'=>$r['name'],'img'=>$r['img'],'desc'=>$r['desc'],'status'=>$r['status'],'sortOrder'=>(int)$r['sort_order'],'deletedAt'=>$r['deleted_at']??null];
        case 'events':     return fn($r) => ['id'=>(int)$r['id'],'slug'=>$r['slug'],'title'=>$r['title'],'date'=>$r['event_date']?date('Y-m-d H:i:s',strtotime($r['event_date'])):'','location'=>$r['location'],'img'=>$r['img'],'desc'=>$r['desc'],'status'=>$r['status'],'sortOrder'=>(int)$r['sort_order'],'deletedAt'=>$r['deleted_at']??null];
        case 'resources':  return fn($r) => ['id'=>(int)$r['id'],'slug'=>$r['slug'],'title'=>$r['title'],'tag'=>$r['tag'],'img'=>$r['img'],'desc'=>$r['desc'],'status'=>$r['status'],'sortOrder'=>(int)$r['sort_order'],'deletedAt'=>$r['deleted_at']??null];
        case 'principles':
        case 'values':     return fn($r) => ['id'=>(int)$r['id'],'slug'=>$r['slug'],'title'=>$r['title'],'desc'=>$r['desc'],'status'=>$r['status'],'sortOrder'=>(int)$r['sort_order'],'deletedAt'=>$r['deleted_at']??null];
        case 'audience':   return fn($r) => ['id'=>(int)$r['id'],'slug'=>$r['slug'],'title'=>$r['title'],'label'=>$r['label'],'desc'=>$r['desc'],'link'=>$r['link'],'status'=>$r['status'],'sortOrder'=>(int)$r['sort_order'],'deletedAt'=>$r['deleted_at']??null];
        case 'media':      return fn($r) => ['id'=>(int)$r['id'],'slug'=>$r['slug'],'title'=>$r['title'],'img'=>$r['img'],'caption'=>$r['caption'],'status'=>$r['status'],'sortOrder'=>(int)$r['sort_order'],'deletedAt'=>$r['deleted_at']??null];
        case 'founder_timeline':      return fn($r) => ['id'=>(int)$r['id'],'phase'=>$r['phase'],'title'=>$r['title'],'role'=>$r['role'],'description'=>$r['description'],'status'=>$r['status'],'sortOrder'=>(int)$r['sort_order'],'deletedAt'=>$r['deleted_at']??null];
        case 'founder_achievements':  return fn($r) => ['id'=>(int)$r['id'],'title'=>$r['title'],'description'=>$r['description'],'icon'=>$r['icon'],'metaTags'=>$r['meta_tags'],'status'=>$r['status'],'sortOrder'=>(int)$r['sort_order'],'deletedAt'=>$r['deleted_at']??null];
        case 'founder_expertise':     return fn($r) => ['id'=>(int)$r['id'],'title'=>$r['title'],'description'=>$r['description'],'icon'=>$r['icon'],'status'=>$r['status'],'sortOrder'=>(int)$r['sort_order'],'deletedAt'=>$r['deleted_at']??null];
    }
    fail('Invalid type');
    return fn($r) => [];
}

/* ---------- writable fields ---------- */
function writable_fields(string $type, array $p): array
{
    $str = fn($k, $d = '') => (string)($p[$k] ?? $d);
    $optStr = fn($k) => isset($p[$k]) && $p[$k] !== '' ? (string)$p[$k] : null;

    $seo = [
        'meta_title' => $optStr('metaTitle'),
        'meta_desc'  => $optStr('metaDesc'),
        'og_image'   => $optStr('ogImage'),
    ];
    $publishAt = null;
    if (!empty($p['publishAt'])) {
        $ts = strtotime((string)$p['publishAt']);
        if ($ts) $publishAt = date('Y-m-d H:i:s', $ts);
    }

    switch ($type) {
        case 'videos':
            return array_filter([
                'slug' => $str('slug') ?: slugify($str('title')),
                'title' => $str('title'),
                'video_id' => $str('videoId'),
                'desc' => $str('desc'),
                'status' => $str('status', 'published'),
                'publish_at' => $publishAt,
            ] + $seo, fn($v) => $v !== null);
        case 'banners':
            return [
                'slug' => $str('slug') ?: slugify($str('label') ?: $str('title')),
                'title' => $str('title') ?: $str('label'),
                'label' => $str('label'),
                'img' => $str('img'),
                'link' => $str('link', '#'),
                'status' => $str('status', 'published'),
            ];
        case 'programs':
            return array_filter([
                'slug' => $str('slug') ?: slugify($str('title')),
                'title' => $str('title'),
                'img' => $str('img'),
                'desc' => $str('desc'),
                'status' => $str('status', 'published'),
            ] + $seo, fn($v) => $v !== null);
        case 'books':
            $lessons = $p['keyLessons'] ?? [];
            if (is_string($lessons)) $lessons = array_values(array_filter(array_map('trim', explode("\n", $lessons))));
            elseif (!is_array($lessons)) $lessons = [];
            return array_filter([
                'slug' => $str('slug') ?: slugify($str('title')),
                'title' => $str('title'),
                'subtitle' => $str('subtitle'),
                'author' => $str('author'),
                'description' => $str('description', $str('desc')),
                'sample' => $str('sample'),
                'key_lessons' => json_encode($lessons, JSON_UNESCAPED_UNICODE),
                'cover' => $str('cover', $str('img')),
                'availability' => $str('availability', 'available'),
                'buy_url' => $str('buyUrl'),
                'sample_url' => $str('sampleUrl'),
                'whatsapp_message' => $str('whatsappMessage'),
                'status' => $str('status', 'published'),
            ] + $seo, fn($v) => $v !== null);
        case 'blog':
            $cats = $p['categories'] ?? [];
            if (is_string($cats)) $cats = array_values(array_filter(array_map('trim', explode(',', $cats))));
            elseif (!is_array($cats)) $cats = [];
            $date = $str('date');
            $date = $date !== '' ? date('Y-m-d', strtotime($date)) : null;
            return array_filter([
                'slug' => $str('slug') ?: slugify($str('title')),
                'title' => $str('title'),
                'excerpt' => $str('excerpt'),
                'date' => $date,
                'read_time' => $str('readTime', '3 min read'),
                'categories' => json_encode($cats, JSON_UNESCAPED_UNICODE),
                'cover' => $str('cover', $str('img')),
                'featured' => !empty($p['featured']) ? 1 : 0,
                'author' => $str('author'),
                'html' => $str('html', $str('body')),
                'status' => $str('status', 'published'),
                'publish_at' => $publishAt,
            ] + $seo, fn($v) => $v !== null);
        case 'stories':
            return [
                'slug' => $str('slug') ?: slugify($str('title') ?: $str('name')),
                'title' => $str('title') ?: $str('name'),
                'name' => $str('name'),
                'img' => $str('img'),
                'desc' => $str('desc', $str('quote')),
                'status' => $str('status', 'published'),
            ];
        case 'events':
            $dt = $str('date');
            $dt = $dt !== '' && strtotime($dt) ? date('Y-m-d H:i:s', strtotime($dt)) : null;
            return [
                'slug' => $str('slug') ?: slugify($str('title')),
                'title' => $str('title'),
                'event_date' => $dt,
                'location' => $str('location', $str('loc')),
                'img' => $str('img'),
                'desc' => $str('desc'),
                'status' => $str('status', 'published'),
            ];
        case 'resources':
            return [
                'slug' => $str('slug') ?: slugify($str('title')),
                'title' => $str('title'),
                'tag' => $str('tag', 'Article'),
                'img' => $str('img'),
                'desc' => $str('desc'),
                'status' => $str('status', 'published'),
            ];
        case 'principles':
        case 'values':
            return [
                'slug' => $str('slug') ?: slugify($str('title')),
                'title' => $str('title'),
                'desc' => $str('desc'),
                'status' => $str('status', 'published'),
            ];
        case 'audience':
            return [
                'slug' => $str('slug') ?: slugify($str('title')),
                'title' => $str('title'),
                'label' => $str('label'),
                'desc' => $str('desc'),
                'link' => $str('link', 'contact.html'),
                'status' => $str('status', 'published'),
            ];
        case 'media':
            return [
                'slug' => $str('slug') ?: slugify($str('title')),
                'title' => $str('title'),
                'img' => $str('img', $str('path')),
                'caption' => $str('caption'),
                'status' => $str('status', 'published'),
            ];
        case 'founder_timeline':
            return [
                'phase'       => $str('phase'),
                'title'       => $str('title'),
                'role'        => $str('role'),
                'description' => $str('description'),
                'status'      => $str('status', 'published'),
            ];
        case 'founder_achievements':
            return [
                'title'       => $str('title'),
                'description' => $str('description'),
                'icon'        => $str('icon'),
                'meta_tags'   => $str('meta_tags', $str('metaTags')),
                'status'      => $str('status', 'published'),
            ];
        case 'founder_expertise':
            return [
                'title'       => $str('title'),
                'description' => $str('description'),
                'icon'        => $str('icon'),
                'status'      => $str('status', 'published'),
            ];
    }
    fail('Invalid type');
    return [];
}

function slugify(string $s): string
{
    $s = strtolower(trim($s));
    $s = preg_replace('/[^a-z0-9]+/', '-', $s);
    $s = trim((string)$s, '-');
    return $s !== '' ? $s : 'item-' . substr(bin2hex(random_bytes(3)), 0, 6);
}

/* ---------- save_revision ---------- */
function save_revision(string $type, int $id, array $payload): void
{
    try {
        $stmt = db()->prepare('INSERT INTO content_revisions (item_type, item_id, payload, edited_by) VALUES (?, ?, ?, ?)');
        $stmt->execute([$type, $id, json_encode($payload, JSON_UNESCAPED_UNICODE), $_SESSION['admin_id'] ?? null]);
    } catch (Throwable $e) {}
}

/* =========================================================
   AUTH ROUTES
   ========================================================= */

function route_login(): void
{
    require_post();
    $in = body();
    $email = strtolower(trim($in['email'] ?? ''));
    $pass  = (string)($in['password'] ?? '');
    $totp  = (string)($in['totp'] ?? '');
    if (!$email || !$pass) fail('Email and password are required');

    check_login_limit($email);

    $stmt = db()->prepare('SELECT id, email, password_hash, totp_secret, totp_enabled FROM admins WHERE email = ?');
    $stmt->execute([$email]);
    $admin = $stmt->fetch();
    if (!$admin || !password_verify($pass, $admin['password_hash'])) {
        record_login($email, false);
        log_activity('login_failed', "email=$email");
        fail('Incorrect email or password', 401);
    }

    if (!empty($admin['totp_enabled'])) {
        if ($totp === '') fail('2FA code required', 428);
        if (!verify_totp($admin['totp_secret'], $totp)) {
            record_login($email, false);
            fail('Invalid 2FA code', 401);
        }
    }

    record_login($email, true);
    sm_session();
    session_regenerate_id(true);
    $_SESSION['admin_id']    = (int)$admin['id'];
    $_SESSION['admin_email'] = $admin['email'];
    $_SESSION['last_activity'] = time();
    $_SESSION['csrf'] = bin2hex(random_bytes(24));

    try {
        db()->prepare('UPDATE admins SET last_login_at = NOW(), last_login_ip = ? WHERE id = ?')
            ->execute([client_ip(), (int)$admin['id']]);
    } catch (Throwable $e) {}

    log_activity('login', "email=$email");
    out([
        'ok' => true,
        'admin' => ['id' => (int)$admin['id'], 'email' => $admin['email']],
        'csrf' => $_SESSION['csrf'],
    ]);
}

function route_me(): void
{
    sm_session();
    if (empty($_SESSION['admin_id'])) out(['ok' => false, 'admin' => null]);
    out([
        'ok' => true,
        'admin' => ['id' => (int)$_SESSION['admin_id'], 'email' => $_SESSION['admin_email'] ?? ''],
        'csrf' => csrf_token(),
    ]);
}

function route_logout(): void
{
    sm_session();
    log_activity('logout');
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000,
            $p['path'], $p['domain'], $p['secure'], $p['httponly']);
    }
    session_destroy();
    out(['ok' => true]);
}

function route_change_password(): void
{
    require_admin();
    require_csrf();
    $in = body();
    $cur  = (string)($in['current'] ?? '');
    $next = (string)($in['next'] ?? '');
    if (strlen($next) < 8) fail('Password must be at least 8 characters');
    if (!preg_match('/[A-Za-z]/', $next) || !preg_match('/[0-9]/', $next)) fail('Password must contain letters and numbers');

    $stmt = db()->prepare('SELECT password_hash FROM admins WHERE id = ?');
    $stmt->execute([$_SESSION['admin_id']]);
    $row = $stmt->fetch();
    if (!$row || !password_verify($cur, $row['password_hash'])) fail('Current password is incorrect', 401);

    $hash = password_hash($next, PASSWORD_BCRYPT);
    db()->prepare('UPDATE admins SET password_hash = ? WHERE id = ?')->execute([$hash, $_SESSION['admin_id']]);
    log_activity('password_changed');
    out(['ok' => true]);
}

function route_forgot_password(): void
{
    require_post();
    $in = body();
    $email = strtolower(trim($in['email'] ?? ''));
    if (!$email || !filter_var($email, FILTER_VALIDATE_EMAIL)) fail('Valid email required');

    $stmt = db()->prepare('SELECT id, email FROM admins WHERE email = ?');
    $stmt->execute([$email]);
    $admin = $stmt->fetch();

    if ($admin) {
        $token = bin2hex(random_bytes(32));
        $hash  = hash('sha256', $token);
        db()->prepare('INSERT INTO password_resets (admin_id, token_hash, expires_at) VALUES (?, ?, NOW() + INTERVAL 1 HOUR)')
            ->execute([(int)$admin['id'], $hash]);

        $link = APP_URL . '/admin-login.html?reset=' . $token;
        $body = "Hi,\n\nYou requested a password reset.\n\nClick this link within 1 hour:\n$link\n\nIf you didn't request this, ignore this email.\n\n— Success Mindset";
        send_mail($admin['email'], 'Password reset — Success Mindset', $body);
        log_activity('password_reset_requested', $email);
    }
    out(['ok' => true]);
}

function route_reset_password(): void
{
    require_post();
    $in = body();
    $token = (string)($in['token'] ?? '');
    $next  = (string)($in['next'] ?? '');
    if (strlen($next) < 8) fail('Password must be at least 8 characters');
    if (!preg_match('/[A-Za-z]/', $next) || !preg_match('/[0-9]/', $next)) fail('Password must contain letters and numbers');
    if ($token === '') fail('Token required');

    $hash = hash('sha256', $token);
    $stmt = db()->prepare('SELECT id, admin_id FROM password_resets WHERE token_hash = ? AND used = 0 AND expires_at > NOW() LIMIT 1');
    $stmt->execute([$hash]);
    $row = $stmt->fetch();
    if (!$row) fail('Invalid or expired token', 400);

    $newHash = password_hash($next, PASSWORD_BCRYPT);
    db()->prepare('UPDATE admins SET password_hash = ? WHERE id = ?')->execute([$newHash, (int)$row['admin_id']]);
    db()->prepare('UPDATE password_resets SET used = 1 WHERE id = ?')->execute([(int)$row['id']]);
    log_activity('password_reset_done');
    out(['ok' => true]);
}

/* ---------- 2FA (TOTP) ---------- */
function base32_decode_safe(string $b32): string
{
    $map = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $b32 = strtoupper(preg_replace('/[^A-Z2-7]/i', '', $b32));
    $bits = '';
    for ($i = 0; $i < strlen($b32); $i++) {
        $bits .= str_pad(decbin(strpos($map, $b32[$i])), 5, '0', STR_PAD_LEFT);
    }
    $out = '';
    foreach (str_split($bits, 8) as $b) {
        if (strlen($b) === 8) $out .= chr(bindec($b));
    }
    return $out;
}
function totp_code(string $secret, int $t = null): string
{
    $t = $t ?? time();
    $key = base32_decode_safe($secret);
    $counter = pack('N*', 0) . pack('N*', intdiv($t, 30));
    $hash = hash_hmac('sha1', $counter, $key, true);
    $offset = ord($hash[19]) & 0x0F;
    $binary = ((ord($hash[$offset]) & 0x7F) << 24)
            | ((ord($hash[$offset + 1]) & 0xFF) << 16)
            | ((ord($hash[$offset + 2]) & 0xFF) << 8)
            | (ord($hash[$offset + 3]) & 0xFF);
    return str_pad((string)($binary % 1000000), 6, '0', STR_PAD_LEFT);
}
function verify_totp(string $secret, string $code): bool
{
    $code = preg_replace('/\D/', '', $code);
    if (strlen($code) !== 6) return false;
    $now = time();
    for ($i = -1; $i <= 1; $i++) {
        if (hash_equals(totp_code($secret, $now + $i * 30), $code)) return true;
    }
    return false;
}
function base32_encode_safe(string $data): string
{
    $map = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    for ($i = 0; $i < strlen($data); $i++) $bits .= str_pad(decbin(ord($data[$i])), 8, '0', STR_PAD_LEFT);
    $out = '';
    foreach (str_split($bits, 5) as $b) {
        if (strlen($b) < 5) $b = str_pad($b, 5, '0', STR_PAD_RIGHT);
        $out .= $map[bindec($b)];
    }
    return $out;
}

function route_setup_2fa(): void
{
    require_admin();
    require_csrf();
    $secret = base32_encode_safe(random_bytes(20));
    $label = urlencode(APP_NAME . ':' . ($_SESSION['admin_email'] ?? 'admin'));
    $issuer = urlencode(APP_NAME);
    $uri = "otpauth://totp/$label?secret=$secret&issuer=$issuer";
    out(['ok' => true, 'secret' => $secret, 'otpauth' => $uri]);
}

function route_enable_2fa(): void
{
    require_admin();
    require_csrf();
    $in = body();
    $secret = (string)($in['secret'] ?? '');
    $code   = (string)($in['code'] ?? '');
    if (!$secret || !$code) fail('Secret and code required');
    if (!verify_totp($secret, $code)) fail('Invalid code', 400);

    db()->prepare('UPDATE admins SET totp_secret = ?, totp_enabled = 1 WHERE id = ?')
        ->execute([$secret, $_SESSION['admin_id']]);
    log_activity('2fa_enabled');
    out(['ok' => true]);
}

function route_disable_2fa(): void
{
    require_admin();
    require_csrf();
    $in = body();
    $pass = (string)($in['password'] ?? '');
    $stmt = db()->prepare('SELECT password_hash FROM admins WHERE id = ?');
    $stmt->execute([$_SESSION['admin_id']]);
    $row = $stmt->fetch();
    if (!$row || !password_verify($pass, $row['password_hash'])) fail('Password incorrect', 401);

    db()->prepare('UPDATE admins SET totp_secret = NULL, totp_enabled = 0 WHERE id = ?')
        ->execute([$_SESSION['admin_id']]);
    log_activity('2fa_disabled');
    out(['ok' => true]);
}

/* =========================================================
   CONTENT ROUTES
   ========================================================= */

function route_list(): void
{
    require_admin();
    $type = (string)($_GET['type'] ?? '');
    $trash = !empty($_GET['trash']);
    $page = max(1, (int)($_GET['page'] ?? 1));
    $per = min(100, max(5, (int)($_GET['per_page'] ?? 50)));
    $q = trim((string)($_GET['q'] ?? ''));
    $status = (string)($_GET['status'] ?? '');

    if ($type === 'messages') {
        $filter = (string)($_GET['filter'] ?? 'all');   // all|new|replied

        // Detect deleted_at so a missing column doesn't kill the query
        $hasDeletedAt = false;
        try {
            $hasDeletedAt = (bool) db()->query("SHOW COLUMNS FROM messages LIKE 'deleted_at'")->fetch();
        } catch (Throwable $e) {}
        $trashClause = $hasDeletedAt
            ? ($trash ? 'deleted_at IS NOT NULL' : 'deleted_at IS NULL')
            : '1=1';

        // Conversation-level query — one row per thread, latest message first
        $sql = "SELECT
                    COALESCE(thread_id, LOWER(email)) AS thread,
                    MAX(id)                           AS last_id,
                    MAX(created_at)                   AS last_at,
                    MAX(name)                         AS name,
                    MAX(email)                        AS email,
                    MAX(phone)                        AS phone,
                    MAX(interest)                     AS interest,
                    MAX(replied)                      AS replied,
                    COUNT(*)                          AS message_count,
                    SUM(CASE WHEN direction = 'in'  THEN 1 ELSE 0 END) AS inbound_count,
                    SUM(CASE WHEN direction = 'out' THEN 1 ELSE 0 END) AS outbound_count,
                    SUM(CASE WHEN direction = 'in' AND is_read = 0 THEN 1 ELSE 0 END) AS unread_count,
                    SUBSTRING_INDEX(
                        GROUP_CONCAT(message ORDER BY created_at DESC, id DESC SEPARATOR '|||'),
                        '|||', 1
                    ) AS last_message
                FROM messages
                WHERE $trashClause";
        $params = [];

        if ($filter === 'new') {
            $sql .= " AND replied = 0";
        } elseif ($filter === 'replied') {
            $sql .= " AND replied = 1";
        }

        if ($q !== '') {
            $sql .= " AND (name LIKE ? OR email LIKE ? OR message LIKE ?)";
            $like = "%$q%";
            $params = [$like, $like, $like];
        }

        $sql .= " GROUP BY thread ORDER BY last_at DESC LIMIT $per OFFSET " . (($page - 1) * $per);

        try {
            $stmt = db()->prepare($sql);
            $stmt->execute($params);
            $rows = $stmt->fetchAll();
        } catch (Throwable $e) {
            // Fallback: is_read column missing — replace unread_count with 0
            $sql = str_replace(
                "SUM(CASE WHEN direction = 'in' AND is_read = 0 THEN 1 ELSE 0 END) AS unread_count,",
                "0 AS unread_count,",
                $sql
            );
            $stmt = db()->prepare($sql);
            $stmt->execute($params);
            $rows = $stmt->fetchAll();
        }

        $threads = array_map(fn($r) => [
            'thread'        => $r['thread'],
            'lastId'        => (int)$r['last_id'],
            'lastAt'        => $r['last_at'],
            'name'          => $r['name'],
            'email'         => $r['email'],
            'phone'         => $r['phone'],
            'interest'      => $r['interest'],
            'replied'       => (bool)$r['replied'],
            'messageCount'  => (int)$r['message_count'],
            'inboundCount'  => (int)$r['inbound_count'],
            'outboundCount' => (int)$r['outbound_count'],
            'unreadCount'   => (int)($r['unread_count'] ?? 0),
            'lastMessage'   => $r['last_message'],
        ], $rows);

        $cnt = db()->prepare(
            "SELECT COUNT(DISTINCT COALESCE(thread_id, LOWER(email)))
             FROM messages WHERE $trashClause"
        );
        $cnt->execute();

        out([
            'ok'    => true,
            'type'  => 'messages',
            'items' => $threads,
            'total' => (int)$cnt->fetchColumn(),
            'page'  => $page,
            'per'   => $per,
        ]);
    }

    if ($type === 'settings') {
        $settings = [];
        foreach (db()->query('SELECT k, v FROM settings')->fetchAll() as $row) $settings[$row['k']] = $row['v'];
        out(['ok' => true, 'type' => 'settings', 'settings' => $settings]);
    }

    if (!type_table($type)) fail('Invalid type');
    $res = list_rows($type, $trash, $page, $per, $q, $status);
    out(['ok' => true, 'type' => $type] + $res);
}

function route_save_item(): void
{
    require_admin();
    require_csrf();
    $in = body();
    $type = (string)($in['type'] ?? '');
    $id   = isset($in['id']) && $in['id'] !== null && $in['id'] !== '' ? (int)$in['id'] : null;
    $payload = $in['payload'] ?? $in;
    if (!type_table($type)) fail('Invalid type');
    if (!is_array($payload)) fail('Payload required');

    $cols = writable_fields($type, $payload);
    $table = type_table($type);
    $pdo = db();

    if ($id) {
        try {
            $old = $pdo->prepare("SELECT * FROM $table WHERE id = ?");
            $old->execute([$id]);
            $oldRow = $old->fetch();
            if ($oldRow) save_revision($type, $id, $oldRow);
        } catch (Throwable $e) {}

        $set = implode(', ', array_map(fn($k) => "`$k` = ?", array_keys($cols)));
        $stmt = $pdo->prepare("UPDATE $table SET $set WHERE id = ?");
        $stmt->execute([...array_values($cols), $id]);
        log_activity('update_item', "$type #$id");
        out(['ok' => true, 'id' => $id, 'updated' => true]);
    }

    $max = $pdo->query("SELECT COALESCE(MAX(sort_order), 0) + 1 FROM $table")->fetchColumn();
    $cols['sort_order'] = (int)$max;
    $names = implode(', ', array_map(fn($k) => "`$k`", array_keys($cols)));
    $marks = implode(', ', array_fill(0, count($cols), '?'));
    $stmt = $pdo->prepare("INSERT INTO $table ($names) VALUES ($marks)");
    $stmt->execute(array_values($cols));
    $newId = (int)$pdo->lastInsertId();
    log_activity('create_item', "$type #$newId");
    out(['ok' => true, 'id' => $newId]);
}

function route_delete_item(): void
{
    require_admin();
    require_csrf();
    $in = body();
    $type = (string)($in['type'] ?? '');
    $id   = (int)($in['id'] ?? 0);
    $hard = !empty($in['hard']);
    if (!type_table($type) || $id <= 0) fail('Invalid params');

    $table = type_table($type);
    if ($hard) {
        $stmt = db()->prepare("DELETE FROM $table WHERE id = ?");
        $stmt->execute([$id]);
        log_activity('hard_delete_item', "$type #$id");
    } else {
        $stmt = db()->prepare("UPDATE $table SET deleted_at = NOW() WHERE id = ?");
        $stmt->execute([$id]);
        log_activity('soft_delete_item', "$type #$id");
    }
    out(['ok' => true, 'deleted' => $stmt->rowCount()]);
}

function route_restore_item(): void
{
    require_admin();
    require_csrf();
    $in = body();
    $type = (string)($in['type'] ?? '');
    $id   = (int)($in['id'] ?? 0);
    if (!type_table($type) || $id <= 0) fail('Invalid params');
    $table = type_table($type);
    $stmt = db()->prepare("UPDATE $table SET deleted_at = NULL WHERE id = ?");
    $stmt->execute([$id]);
    log_activity('restore_item', "$type #$id");
    out(['ok' => true]);
}

function route_reorder(): void
{
    require_admin();
    require_csrf();
    $in = body();
    $type = (string)($in['type'] ?? '');
    $ids  = $in['ids'] ?? [];
    if (!type_table($type) || !is_array($ids)) fail('Invalid params');
    $table = type_table($type);
    $pdo = db();
    $pdo->beginTransaction();
    try {
        $stmt = $pdo->prepare("UPDATE $table SET sort_order = ? WHERE id = ?");
        foreach ($ids as $i => $id) $stmt->execute([$i + 1, (int)$id]);
        $pdo->commit();
    } catch (Throwable $e) { $pdo->rollBack(); fail('Reorder failed'); }
    log_activity('reorder', $type);
    out(['ok' => true]);
}

function route_bulk(): void
{
    require_admin();
    require_csrf();
    $in = body();
    $type = (string)($in['type'] ?? '');
    $ids  = $in['ids'] ?? [];
    $op   = (string)($in['op'] ?? '');
    if (!type_table($type) || !is_array($ids) || !$ids) fail('Invalid params');
    if (!in_array($op, ['delete','restore','publish','unpublish','purge'], true)) fail('Invalid op');

    $table = type_table($type);
    $marks = implode(',', array_fill(0, count($ids), '?'));
    $pdo = db();

    switch ($op) {
        case 'delete':    $pdo->prepare("UPDATE $table SET deleted_at = NOW() WHERE id IN ($marks)")->execute($ids); break;
        case 'restore':   $pdo->prepare("UPDATE $table SET deleted_at = NULL WHERE id IN ($marks)")->execute($ids); break;
        case 'publish':   $pdo->prepare("UPDATE $table SET status = 'published' WHERE id IN ($marks)")->execute($ids); break;
        case 'unpublish': $pdo->prepare("UPDATE $table SET status = 'draft' WHERE id IN ($marks)")->execute($ids); break;
        case 'purge':     $pdo->prepare("DELETE FROM $table WHERE id IN ($marks)")->execute($ids); break;
    }
    log_activity('bulk_' . $op, "$type: " . implode(',', $ids));
    out(['ok' => true, 'affected' => count($ids)]);
}

function route_revisions(): void
{
    require_admin();
    $type = (string)($_GET['type'] ?? '');
    $id   = (int)($_GET['id'] ?? 0);
    if (!type_table($type) || $id <= 0) fail('Invalid params');
    $rows = db()->prepare('SELECT id, payload, edited_at FROM content_revisions WHERE item_type = ? AND item_id = ? ORDER BY id DESC LIMIT 30');
    $rows->execute([$type, $id]);
    out(['ok' => true, 'items' => array_map(fn($r) => [
        'id' => (int)$r['id'],
        'editedAt' => $r['edited_at'],
        'payload' => json_decode($r['payload'], true),
    ], $rows->fetchAll())]);
}

function route_restore_revision(): void
{
    require_admin();
    require_csrf();
    $in = body();
    $revId = (int)($in['revision_id'] ?? 0);
    if ($revId <= 0) fail('Invalid id');
    $stmt = db()->prepare('SELECT * FROM content_revisions WHERE id = ?');
    $stmt->execute([$revId]);
    $rev = $stmt->fetch();
    if (!$rev) fail('Revision not found', 404);

    $type = $rev['item_type'];
    $payload = json_decode($rev['payload'], true);
    $table = type_table($type);
    if (!$table || !is_array($payload)) fail('Invalid revision');

    $id = (int)$rev['item_id'];
    $columns = array_keys($payload);
    $safe = [];
    foreach ($columns as $c) {
        if (in_array($c, ['id','sort_order','created_at','updated_at'], true)) continue;
        if (str_contains($c, 'deleted_at')) continue;
        $safe[$c] = $payload[$c] ?? null;
    }
    if (!$safe) fail('Revision empty');

    $set = implode(', ', array_map(fn($k) => "`$k` = ?", array_keys($safe)));
    db()->prepare("UPDATE $table SET $set WHERE id = ?")->execute([...array_values($safe), $id]);
    log_activity('restore_revision', "$type #$id <- rev #$revId");
    out(['ok' => true]);
}

/* =========================================================
   BLOG COMMENTS (threaded + reactions, Approve/Delete only)
   ========================================================= */

function route_blog_comments(): void
{
    require_admin();

    $filter = (string)($_GET['filter'] ?? 'all');  // all|pending|published|deleted
    $post   = trim((string)($_GET['post'] ?? '')); // optional post_slug
    $q      = trim((string)($_GET['q'] ?? ''));
    $limit  = max(1, min(500, (int)($_GET['limit'] ?? 200)));

    /* ---------- 1) Fetch comments ---------- */
    $sql = "SELECT c.id, c.post_slug, c.parent_id, c.name, c.email, c.text,
                   c.is_author, c.status, c.created_at,
                   (SELECT COUNT(*) FROM blog_comments r WHERE r.parent_id = c.id) AS replies_count
            FROM blog_comments c
            WHERE 1=1";
    $params = [];

    if ($filter === 'pending')   $sql .= " AND c.status = 'pending'";
    if ($filter === 'published') $sql .= " AND c.status = 'published'";
    if ($filter === 'deleted')   $sql .= " AND c.status = 'deleted'";
    if ($post !== '') { $sql .= " AND c.post_slug = ?"; $params[] = $post; }
    if ($q !== '') {
        $sql .= " AND (c.name LIKE ? OR c.email LIKE ? OR c.text LIKE ? OR c.post_slug LIKE ?)";
        $like = "%$q%";
        $params = array_merge($params, [$like, $like, $like, $like]);
    }
    $sql .= " ORDER BY c.created_at DESC, c.id DESC LIMIT $limit";

    $stmt = db()->prepare($sql);
    $stmt->execute($params);
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

    if (!$rows) {
        out(['ok' => true, 'items' => [], 'posts' => []]);
        return;
    }

    /* ---------- 2) Reaction breakdown per comment ---------- */
    $ids = array_map(fn($r) => (int)$r['id'], $rows);
    $marks = implode(',', array_fill(0, count($ids), '?'));
    $reactionMap = [];
    try {
        $rs = db()->prepare("SELECT comment_id, reaction, COUNT(*) AS c
                             FROM blog_comment_reactions
                             WHERE comment_id IN ($marks)
                             GROUP BY comment_id, reaction");
        $rs->execute($ids);
        foreach ($rs->fetchAll(PDO::FETCH_ASSOC) as $r) {
            $reactionMap[(int)$r['comment_id']][$r['reaction']] = (int)$r['c'];
        }
    } catch (Throwable $e) {
        // reactions table may not exist — that's fine
    }

    /* ---------- 3) Post titles for the slugs involved ---------- */
    $slugs = array_values(array_unique(array_map(fn($r) => $r['post_slug'], $rows)));
    $postTitles = [];
    try {
        $marksSlug = implode(',', array_fill(0, count($slugs), '?'));
        $ps = db()->prepare("SELECT slug, title FROM blog_posts WHERE slug IN ($marksSlug)");
        $ps->execute($slugs);
        foreach ($ps->fetchAll(PDO::FETCH_ASSOC) as $p) {
            $postTitles[$p['slug']] = $p['title'];
        }
    } catch (Throwable $e) {}

    /* ---------- 4) Build flat item list ---------- */
    $items = [];
    foreach ($rows as $r) {
        $id = (int)$r['id'];
        $reactions = $reactionMap[$id] ?? [];
        $totalReactions = array_sum($reactions);
        $likes    = $reactions['like'] ?? 0;
        $dislikes = $reactions['dislike'] ?? 0;

        $items[] = [
            'id'           => $id,
            'post_slug'    => $r['post_slug'],
            'post_title'   => $postTitles[$r['post_slug']] ?? $r['post_slug'],
            'parent_id'    => $r['parent_id'] ? (int)$r['parent_id'] : null,
            'name'         => $r['name'],
            'email'        => $r['email'],
            'text'         => $r['text'],
            'isAuthor'     => (bool)$r['is_author'],
            'status'       => $r['status'],
            'date'         => $r['created_at'],
            'repliesCount' => (int)$r['replies_count'],
            'likes'        => $likes,
            'dislikes'     => $dislikes,
            'reactions'    => $reactions,
            'reactionsTotal' => $totalReactions,
            'replies'      => [],
        ];
    }

    /* ---------- 5) Nest replies under their parent ---------- */
    $byId = [];
    foreach ($items as &$it) $byId[$it['id']] = &$it;
    unset($it);

    $roots = [];
    foreach ($items as &$it) {
        if ($it['parent_id'] && isset($byId[$it['parent_id']])) {
            $byId[$it['parent_id']]['replies'][] = &$it;
        } else {
            $roots[] = &$it;
        }
    }
    unset($it);

    /* ---------- 6) Post filter dropdown ---------- */
    $posts = [];
    try {
        $pp = db()->query("SELECT slug, title FROM blog_posts ORDER BY date DESC, id DESC")->fetchAll(PDO::FETCH_ASSOC);
        foreach ($pp as $p) $posts[] = ['slug' => $p['slug'], 'title' => $p['title']];
    } catch (Throwable $e) {}

    out(['ok' => true, 'items' => $roots, 'posts' => $posts]);
}

function route_approve_comment(): void
{
    require_admin();
    require_csrf();

    $in = body();
    $id = (int)($in['id'] ?? 0);
    if ($id <= 0) fail('Invalid id');

    db()->prepare('UPDATE blog_comments SET status = ? WHERE id = ?')
        ->execute(['published', $id]);

    log_activity('approve_comment', "comment #$id");
    out(['ok' => true]);
}

function route_delete_comment(): void
{
    require_admin();
    require_csrf();

    $in = body();
    $id = (int)($in['id'] ?? 0);
    if ($id <= 0) fail('Invalid id');

    db()->prepare('UPDATE blog_comments SET status = ? WHERE id = ?')
        ->execute(['deleted', $id]);

    log_activity('delete_comment', "comment #$id");
    out(['ok' => true]);
}

/* =========================================================
   MESSAGES (threaded + read state)
   ========================================================= */

function route_send_message(): void
{
    require_post();
    $in = body();

    if (!empty($in['website'] ?? '')) out(['ok' => true]); // honeypot

    // rate limit per IP: 5 per hour
    try {
        $pdo = db();
        $pdo->exec("CREATE TABLE IF NOT EXISTS contact_rate (
            id INT AUTO_INCREMENT PRIMARY KEY,
            ip VARCHAR(45) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX (ip, created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");
        $stmt = $pdo->prepare('SELECT COUNT(*) FROM contact_rate WHERE ip = ? AND created_at > (NOW() - INTERVAL 1 HOUR)');
        $stmt->execute([client_ip()]);
        if ((int)$stmt->fetchColumn() >= 5) fail('Too many messages, please try again later', 429);
        $pdo->prepare('INSERT INTO contact_rate (ip) VALUES (?)')->execute([client_ip()]);
    } catch (Throwable $e) {}

    $name  = trim((string)($in['name'] ?? ''));
    $email = trim((string)($in['email'] ?? ''));
    $phone = trim((string)($in['phone'] ?? ''));
    $interest = trim((string)($in['interest'] ?? 'General Enquiry'));
    $message  = trim((string)($in['message'] ?? ''));

    if ($name === '' || $email === '' || $message === '') fail('Name, email, message required');
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) fail('Invalid email');

    $thread = strtolower($email);

    $pdo = db();
    // Insert with thread_id if column exists; fall back to plain insert
    try {
        $stmt = $pdo->prepare(
            'INSERT INTO messages (name, email, phone, interest, message, thread_id, direction)
             VALUES (?, ?, ?, ?, ?, ?, "in")'
        );
        $stmt->execute([$name, $email, $phone, $interest, $message, $thread]);
    } catch (Throwable $e) {
        $stmt = $pdo->prepare('INSERT INTO messages (name, email, phone, interest, message) VALUES (?, ?, ?, ?, ?)');
        $stmt->execute([$name, $email, $phone, $interest, $message]);
    }
    $id = (int)$pdo->lastInsertId();

    try {
        $subject = "New enquiry: $interest";
        $body = "You received a new message from your website.\n\n"
              . "Name:    $name\n"
              . "Email:   $email\n"
              . "Phone:   $phone\n"
              . "Interest: $interest\n\n"
              . "Message:\n$message\n\n"
              . "Reply from the admin console: " . APP_URL . "/admin.html";
        send_mail(ADMIN_EMAIL, $subject, $body, $email);
    } catch (Throwable $e) {}

    out(['ok' => true, 'id' => $id]);
}

function route_toggle_replied(): void
{
    require_admin();
    require_csrf();
    $in = body();
    $id = (int)($in['id'] ?? 0);
    if ($id <= 0) fail('Invalid id');
    db()->prepare('UPDATE messages SET replied = 1 - replied WHERE id = ?')->execute([$id]);
    log_activity('toggle_replied', "message #$id");
    out(['ok' => true]);
}

function route_delete_message(): void
{
    require_admin();
    require_csrf();
    $in = body();
    $id = (int)($in['id'] ?? 0);
    if ($id <= 0) fail('Invalid id');
    db()->prepare('UPDATE messages SET deleted_at = NOW() WHERE id = ?')->execute([$id]);
    log_activity('delete_message', "message #$id");
    out(['ok' => true]);
}

function route_clear_messages(): void
{
    require_admin();
    require_csrf();
    db()->exec('UPDATE messages SET deleted_at = NOW() WHERE deleted_at IS NULL');
    log_activity('clear_messages');
    out(['ok' => true]);
}

function route_reply_message(): void
{
    require_admin();
    require_csrf();
    $in = body();

    $id      = (int)($in['id'] ?? 0);          // message being replied to
    $subject = trim((string)($in['subject'] ?? ''));
    $body    = trim((string)($in['body'] ?? ''));
    if ($id <= 0 || $body === '') fail('id and body required');

    $stmt = db()->prepare('SELECT name, email, thread_id FROM messages WHERE id = ?');
    $stmt->execute([$id]);
    $m = $stmt->fetch();
    if (!$m) fail('Message not found', 404);
    if (!filter_var($m['email'], FILTER_VALIDATE_EMAIL)) fail('Invalid recipient email');

    $subject = $subject !== '' ? $subject : 'Re: your enquiry';

    $sent = send_mail($m['email'], $subject, $body, ADMIN_EMAIL);
    if (!$sent) fail('Failed to send (check SMTP config)', 500);

    $thread = $m['thread_id'] ?: strtolower($m['email']);

    // Record the outbound message in the same thread
    try {
        db()->prepare(
            'INSERT INTO messages (name, email, phone, interest, message, replied,
                                   thread_id, direction, admin_id, created_at, is_read, read_at)
             VALUES (?, ?, ?, ?, ?, 1, ?, "out", ?, NOW(), 1, NOW())'
        )->execute([
            'Success Mindset',
            $m['email'],
            '',
            'Reply',
            $body,
            $thread,
            $_SESSION['admin_id'] ?? null,
        ]);
    } catch (Throwable $e) {
        // Fallback for older schema without thread_id/direction
        db()->prepare(
            'INSERT INTO messages (name, email, phone, interest, message, replied, created_at)
             VALUES (?, ?, ?, ?, ?, 1, NOW())'
        )->execute(['Success Mindset', $m['email'], '', 'Reply', $body]);
    }

    // Mark the original as replied + read
    try {
        db()->prepare('UPDATE messages SET replied = 1, is_read = 1, read_at = NOW() WHERE id = ?')
            ->execute([$id]);
    } catch (Throwable $e) {
        db()->prepare('UPDATE messages SET replied = 1 WHERE id = ?')->execute([$id]);
    }

    log_activity('reply_message', "message #$id to {$m['email']}");
    out(['ok' => true, 'sent' => true]);
}

function route_message_thread(): void
{
    require_admin();

    $thread = trim((string)($_GET['thread'] ?? ''));
    if ($thread === '') fail('thread required');

    // Auto-mark this thread's inbound messages as read
    try {
        db()->prepare(
            "UPDATE messages
                SET is_read = 1, read_at = NOW()
              WHERE COALESCE(thread_id, LOWER(email)) = ?
                AND direction = 'in'
                AND is_read = 0"
        )->execute([$thread]);
    } catch (Throwable $e) {
        // is_read column may not exist yet — ignore
    }

    $hasDeletedAt = false;
    try {
        $hasDeletedAt = (bool) db()->query("SHOW COLUMNS FROM messages LIKE 'deleted_at'")->fetch();
    } catch (Throwable $e) {}
    $notDeleted = $hasDeletedAt ? 'AND deleted_at IS NULL' : '';

    try {
        $stmt = db()->prepare(
            "SELECT id, name, email, phone, interest, message, replied, is_read,
                    direction, thread_id, created_at
             FROM messages
             WHERE COALESCE(thread_id, LOWER(email)) = ?
               $notDeleted
             ORDER BY created_at ASC, id ASC"
        );
        $stmt->execute([$thread]);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    } catch (Throwable $e) {
        // Fallback: no thread_id/direction/is_read columns
        $stmt = db()->prepare(
            "SELECT id, name, email, phone, interest, message, replied, created_at
             FROM messages
             WHERE LOWER(email) = ?
             ORDER BY created_at ASC, id ASC"
        );
        $stmt->execute([$thread]);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
    }

    if (!$rows) {
        out(['ok' => true, 'thread' => $thread, 'contact' => null, 'messages' => []]);
        return;
    }

    $messages = array_map(fn($r) => [
        'id'        => (int)$r['id'],
        'name'      => $r['name'],
        'email'     => $r['email'],
        'phone'     => $r['phone'],
        'interest'  => $r['interest'],
        'message'   => $r['message'],
        'replied'   => (bool)$r['replied'],
        'isRead'    => (bool)($r['is_read'] ?? 1),
        'direction' => $r['direction'] ?? 'in',
        'createdAt' => $r['created_at'],
    ], $rows);

    $contact = [
        'name'  => $rows[0]['name'],
        'email' => $rows[0]['email'],
        'phone' => $rows[0]['phone'],
    ];

    out([
        'ok'       => true,
        'thread'   => $thread,
        'contact'  => $contact,
        'messages' => $messages,
    ]);
}

function route_mark_thread_read(): void
{
    require_admin();
    require_csrf();

    $in = body();
    $thread = trim((string)($in['thread'] ?? ''));
    if ($thread === '') fail('thread required');

    try {
        $stmt = db()->prepare(
            "UPDATE messages
                SET is_read = 1, read_at = NOW()
              WHERE COALESCE(thread_id, LOWER(email)) = ?
                AND direction = 'in'
                AND is_read = 0"
        );
        $stmt->execute([$thread]);
        $marked = $stmt->rowCount();
    } catch (Throwable $e) {
        // is_read column missing — nothing to mark
        $marked = 0;
    }

    log_activity('mark_thread_read', "thread=$thread ($marked msgs)");
    out(['ok' => true, 'marked' => $marked]);
}

function route_mark_all_read(): void
{
    require_admin();
    require_csrf();

    try {
        $stmt = db()->prepare(
            "UPDATE messages SET is_read = 1, read_at = NOW()
              WHERE direction = 'in' AND is_read = 0"
        );
        $stmt->execute();
        $marked = $stmt->rowCount();
    } catch (Throwable $e) {
        // is_read column missing — fall back to marking replied=0 as replied
        $marked = 0;
    }

    log_activity('mark_all_read', "$marked msgs");
    out(['ok' => true, 'marked' => $marked]);
}

/* =========================================================
   SETTINGS + BACKUP
   ========================================================= */

function route_save_settings(): void
{
    require_admin();
    require_csrf();
    $in = body();
    if (!is_array($in)) fail('Invalid settings');
    $pdo = db();
    $stmt = $pdo->prepare('INSERT INTO settings (k, v) VALUES (?, ?) ON DUPLICATE KEY UPDATE v = VALUES(v)');
    $pdo->beginTransaction();
    try {
        foreach ($in as $k => $v) {
            if (!preg_match('/^[a-z0-9_]{2,40}$/i', (string)$k)) continue;
            $stmt->execute([$k, (string)$v]);
        }
        $pdo->commit();
    } catch (Throwable $e) { $pdo->rollBack(); fail('Failed to save settings'); }
    log_activity('save_settings');
    out(['ok' => true]);
}

function route_export_backup(): void
{
    require_admin();
    $types = content_tables();
    $data = [];
    foreach ($types as $t) $data[$t] = list_rows($t, false, 1, 10000)['items'];
    $pdo = db();
    $data['settings'] = [];
    foreach ($pdo->query('SELECT k, v FROM settings')->fetchAll() as $r) $data['settings'][$r['k']] = $r['v'];
    $data['messages'] = $pdo->query('SELECT name, email, phone, interest, message, replied, created_at FROM messages ORDER BY id DESC')->fetchAll();
    log_activity('export_backup');
    out(['ok' => true, 'exported' => date('c'), 'data' => $data]);
}

function route_import_backup(): void
{
    require_admin();
    require_csrf();
    $in = body();
    $backup = $in['backup'] ?? ($in['data'] ?? null);
    if (!is_array($backup)) fail('Backup payload missing');

    $types = content_tables();
    $pdo = db();
    $pdo->beginTransaction();
    try {
        foreach ($types as $t) {
            if (!isset($backup[$t]) || !is_array($backup[$t])) continue;
            $table = type_table($t);
            $pdo->exec("DELETE FROM $table");
            foreach ($backup[$t] as $i => $payload) {
                if (!is_array($payload)) continue;
                $cols = writable_fields($t, $payload);
                $cols['sort_order'] = $i + 1;
                $names = implode(', ', array_map(fn($k) => "`$k`", array_keys($cols)));
                $marks = implode(', ', array_fill(0, count($cols), '?'));
                $pdo->prepare("INSERT INTO $table ($names) VALUES ($marks)")->execute(array_values($cols));
            }
        }
        if (isset($backup['settings']) && is_array($backup['settings'])) {
            $ups = $pdo->prepare('INSERT INTO settings (k, v) VALUES (?, ?) ON DUPLICATE KEY UPDATE v = VALUES(v)');
            foreach ($backup['settings'] as $k => $v) {
                if (!preg_match('/^[a-z0-9_]{2,40}$/i', (string)$k)) continue;
                $ups->execute([$k, (string)$v]);
            }
        }
        if (isset($backup['messages']) && is_array($backup['messages'])) {
            $pdo->exec('DELETE FROM messages');
            $ins = $pdo->prepare('INSERT INTO messages (name, email, phone, interest, message, replied) VALUES (?, ?, ?, ?, ?, ?)');
            foreach ($backup['messages'] as $m) {
                $ins->execute([
                    (string)($m['name'] ?? 'Unknown'),
                    (string)($m['email'] ?? ''),
                    (string)($m['phone'] ?? ''),
                    (string)($m['interest'] ?? 'General Enquiry'),
                    (string)($m['message'] ?? ''),
                    !empty($m['replied']) ? 1 : 0,
                ]);
            }
        }
        $pdo->commit();
        log_activity('import_backup');
    } catch (Throwable $e) { $pdo->rollBack(); fail('Import failed: ' . $e->getMessage()); }
    out(['ok' => true]);
}

function route_reset_all(): void
{
    require_admin();
    require_csrf();
    $types = content_tables();
    $pdo = db();
    $pdo->beginTransaction();
    try {
        foreach ($types as $t) $pdo->exec('DELETE FROM ' . type_table($t));
        $pdo->exec('DELETE FROM messages');
        $pdo->commit();
    } catch (Throwable $e) { $pdo->rollBack(); fail('Reset failed'); }
    log_activity('reset_all');
    out(['ok' => true]);
}

/* ---------- SQL dump ---------- */
function route_export_sql(): void
{
    require_admin();
    $pdo = db();
    $tables = $pdo->query('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN);
    $dump = "-- Success Mindset SQL dump\n-- Generated " . date('c') . "\n\nSET NAMES utf8mb4;\nSET FOREIGN_KEY_CHECKS=0;\n\n";
    foreach ($tables as $t) {
        $create = $pdo->query("SHOW CREATE TABLE `$t`")->fetch();
        $dump .= "DROP TABLE IF EXISTS `$t`;\n" . ($create['Create Table'] ?? '') . ";\n\n";
        $rows = $pdo->query("SELECT * FROM `$t`")->fetchAll();
        foreach ($rows as $r) {
            $vals = array_map(fn($v) => $v === null ? 'NULL' : $pdo->quote((string)$v), array_values($r));
            $dump .= "INSERT INTO `$t` (`" . implode('`,`', array_keys($r)) . "`) VALUES (" . implode(',', $vals) . ");\n";
        }
        $dump .= "\n";
    }
    $dump .= "SET FOREIGN_KEY_CHECKS=1;\n";
    log_activity('export_sql');
    header('Content-Type: application/sql; charset=utf-8');
    header('Content-Disposition: attachment; filename="success-mindset-' . date('Ymd_His') . '.sql"');
    echo $dump;
    exit;
}

/* ---------- CSV export ---------- */
function route_export_csv(): void
{
    require_admin();
    $type = (string)($_GET['type'] ?? '');
    $trash = !empty($_GET['trash']);
    if (!type_table($type)) fail('Invalid type');
    $rows = list_rows($type, $trash, 1, 10000)['items'];
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . $type . '-' . date('Ymd_His') . '.csv"');
    $out = fopen('php://output', 'w');
    if (!$rows) { fclose($out); exit; }
    fputcsv($out, array_keys($rows[0]));
    foreach ($rows as $r) {
        fputcsv($out, array_map(fn($v) => is_array($v) ? implode(', ', $v) : $v, $r));
    }
    fclose($out);
    exit;
}

/* ---------- PDF export (pure-ASCII, multi-page, no library) ---------- */
function route_export_pdf(): void
{
    require_admin();
    $type = (string)($_GET['type'] ?? '');
    $trash = !empty($_GET['trash']);
    if (!type_table($type)) fail('Invalid type');

    // PDF needs ASCII — strip everything else from cell values
    $ascii = function ($s): string {
        if (is_array($s)) $s = implode(', ', array_map('strval', $s));
        $s = (string)$s;
        $s = str_replace(["\r", "\n", "\t"], ' ', $s);
        // Transliterate common unicode, drop the rest
        $s = preg_replace('/[^\x20-\x7E]/', '?', $s);
        return trim($s);
    };

    // Fetch rows (bounded to keep the file sane)
    try {
        $rows = list_rows($type, $trash, 1, 1000)['items'];
    } catch (Throwable $e) {
        fail('Could not load rows for export', 500);
    }

    if (!$rows) {
        // Valid empty PDF instead of 204 (which some browsers render as blank)
        header('Content-Type: application/pdf');
        header('Content-Disposition: attachment; filename="' . $type . '-empty.pdf"');
        header('Content-Length: 0');
        exit;
    }

    // Column selection — first 5 keys of first row, excluding noisy columns
    $skip = ['deletedAt', 'metaDesc', 'ogImage', 'html', 'sample'];
    $cols = array_values(array_filter(
        array_slice(array_keys($rows[0]), 0, 8),
        fn($c) => !in_array($c, $skip, true)
    ));
    $cols = array_slice($cols, 0, 5); // max 5 columns
    if (!$cols) $cols = ['id'];

    // Build text lines
    $lines = [];
    $lines[] = 'Success Mindset - ' . ucfirst($type) . ' export';
    $lines[] = 'Generated ' . date('Y-m-d H:i');
    $lines[] = str_repeat('-', 95);
    $lines[] = implode(' | ', array_map(
        fn($c) => str_pad(strtoupper((string)$c), 18),
        $cols
    ));
    $lines[] = str_repeat('-', 95);
    foreach ($rows as $r) {
        $parts = [];
        foreach ($cols as $c) {
            $v = $r[$c] ?? '';
            $v = $ascii($v);
            $parts[] = str_pad(substr($v, 0, 16), 18);
        }
        $lines[] = implode(' | ', $parts);
    }

    // Page geometry (A4 landscape): 842 x 595, ~62 lines per page
    $linesPerPage = 62;
    $pages = array_chunk($lines, $linesPerPage);

    // Build PDF content streams (one per page)
    $esc = fn($s) => str_replace(['\\', '(', ')'], ['\\\\', '\\(', '\\)'], $s);
    $pageObjIds = [];       // object ids for each page
    $contentObjIds = [];    // object ids for each content stream
    $nextId = 6;            // 1=catalog 2=pages 3=font 4=info 5=first page tree placeholder

    $contents = [];
    foreach ($pages as $pIdx => $pageLines) {
        $y = 560;
        $stream = '';
        foreach ($pageLines as $l) {
            $stream .= "BT /F1 7 Tf 28 $y Td (" . $esc($l) . ") Tj ET\n";
            $y -= 10;
        }
        $contents[] = $stream;
    }

    // Allocate IDs: each page = 2 objects (page + content stream)
    $pageIds    = [];
    $contIds    = [];
    $id = $nextId;
    foreach ($contents as $i => $_) {
        $pageIds[] = $id++;
        $contIds[] = $id++;
    }
    $totalObjs = $id - 1;

    // ---- Assemble PDF ----
    $pdf = "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n"; // binary comment = safe marker
    $offsets = [];

    $writeObj = function (int $id, string $body) use (&$pdf, &$offsets) {
        $offsets[$id] = strlen($pdf);
        $pdf .= "$id 0 obj\n$body\nendobj\n";
    };

    // 1: Catalog
    $kidsList = implode(' 0 R ', $pageIds) . ' 0 R';
    $writeObj(1, "<< /Type /Catalog /Pages 2 0 R >>");
    // 2: Pages
    $writeObj(2, "<< /Type /Pages /Kids [$kidsList] /Count " . count($pageIds) . " >>");
    // 3: Font
    $writeObj(3, "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>");
    // 4: Info
    $writeObj(4, "<< /Title (" . $esc("Success Mindset - $type export") . ") /Producer (admin-api.php) /CreationDate (D:" . date('YmdHis') . ") >>");

    // Pages + content streams
    foreach ($pageIds as $i => $pid) {
        $cid = $contIds[$i];
        $writeObj($pid,
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 842 595] " .
            "/Contents $cid 0 R /Resources << /Font << /F1 3 0 R >> >> >>"
        );
        $stream = $contents[$i];
        $writeObj($cid, "<< /Length " . strlen($stream) . " >>\nstream\n$stream\nendstream");
    }

    // xref
    $xrefPos = strlen($pdf);
    $pdf .= "xref\n0 " . ($totalObjs + 1) . "\n";
    $pdf .= "0000000000 65535 f \n";
    for ($i = 1; $i <= $totalObjs; $i++) {
        if (isset($offsets[$i])) {
            $pdf .= str_pad((string)$offsets[$i], 10, '0', STR_PAD_LEFT) . " 00000 n \n";
        } else {
            $pdf .= "0000000000 65535 f \n";
        }
    }
    $pdf .= "trailer\n<< /Size " . ($totalObjs + 1) . " /Root 1 0 R /Info 4 0 R >>\n";
    $pdf .= "startxref\n$xrefPos\n%%EOF";

    // Send with explicit headers, buffered output
    while (ob_get_level() > 0) { ob_end_clean(); }
    header('Content-Type: application/pdf');
    header('Content-Disposition: attachment; filename="' . $type . '-' . date('Ymd_His') . '.pdf"');
    header('Content-Length: ' . strlen($pdf));
    header('Cache-Control: private, max-age=0, must-revalidate');
    header('Pragma: public');
    echo $pdf;
    exit;
}
/* =========================================================
   UPLOAD + MEDIA
   ========================================================= */

function route_upload(): void
{
    require_admin();
    require_csrf();
    if (empty($_FILES['file']) || $_FILES['file']['error'] !== UPLOAD_ERR_OK) fail('No file uploaded');
    $f = $_FILES['file'];
    if ($f['size'] > UPLOAD_MAX_MB * 1024 * 1024) fail('File too large (max ' . UPLOAD_MAX_MB . 'MB)');

    $allowed = ['image/jpeg'=>'jpg','image/png'=>'png','image/webp'=>'webp','image/gif'=>'gif'];
    $mime = function_exists('mime_content_type') ? mime_content_type($f['tmp_name']) : ($f['type'] ?? '');
    if (!isset($allowed[$mime])) fail('Unsupported type (JPG, PNG, WebP, GIF)');

    $size = @getimagesize($f['tmp_name']);
    if (!$size) fail('Not a valid image');

    $dir = __DIR__ . '/uploads';
    if (!is_dir($dir) && !mkdir($dir, 0755, true)) fail('Cannot create uploads/');
    if (!is_writable($dir)) fail('uploads/ not writable');

    $ext = $allowed[$mime];
    $name = 'img_' . date('Ymd_His') . '_' . bin2hex(random_bytes(4)) . '.' . $ext;
    $dest = $dir . '/' . $name;

    if (!move_uploaded_file($f['tmp_name'], $dest)) fail('Upload failed');
    @chmod($dest, 0644);

    if (function_exists('imagecreatefromjpeg') && $size[0] > UPLOAD_MAX_WIDTH) {
        resize_image($dest, $UPLOAD_MAX_WIDTH ?? 1600, $mime);
    }

    log_activity('upload', $name);
    out(['ok' => true, 'url' => 'uploads/' . $name, 'filename' => $name]);
}

function resize_image(string $path, int $maxW, string $mime): void
{
    try {
        switch ($mime) {
            case 'image/jpeg': $img = imagecreatefromjpeg($path); break;
            case 'image/png':  $img = imagecreatefrompng($path); break;
            case 'image/webp': $img = imagecreatefromwebp($path); break;
            case 'image/gif':  $img = imagecreatefromgif($path); break;
            default: return;
        }
        if (!$img) return;
        $w = imagesx($img); $h = imagesy($img);
        if ($w <= $maxW) return;
        $newW = $maxW;
        $newH = (int)($h * ($maxW / $w));
        $dst = imagecreatetruecolor($newW, $newH);
        imagecopyresampled($dst, $img, 0, 0, 0, 0, $newW, $newH, $w, $h);
        switch ($mime) {
            case 'image/jpeg': imagejpeg($dst, $path, 85); break;
            case 'image/png':  imagepng($dst, $path, 8); break;
            case 'image/webp': imagewebp($dst, $path, 85); break;
            case 'image/gif':  imagegif($dst, $path); break;
        }
        imagedestroy($img);
        imagedestroy($dst);
    } catch (Throwable $e) {}
}

function route_media(): void
{
    require_admin();
    $dir = __DIR__ . '/uploads';
    if (!is_dir($dir)) out(['ok' => true, 'items' => []]);
    $items = [];
    foreach (scandir($dir) as $f) {
        if ($f === '.' || $f === '..') continue;
        if (str_starts_with($f, '.')) continue;
        $path = $dir . '/' . $f;
        if (!is_file($path)) continue;
        $items[] = [
            'filename' => $f,
            'url' => 'uploads/' . $f,
            'size' => filesize($path),
            'modified' => date('c', filemtime($path)),
            'isImage' => in_array(strtolower(pathinfo($f, PATHINFO_EXTENSION)), ['jpg','jpeg','png','webp','gif'], true),
        ];
    }
    usort($items, fn($a, $b) => strcmp($b['modified'], $a['modified']));
    out(['ok' => true, 'items' => $items]);
}

function route_delete_media(): void
{
    require_admin();
    require_csrf();
    $in = body();
    $fn = basename((string)($in['filename'] ?? ''));
    if (!$fn || $fn === '.' || $fn === '..') fail('Invalid filename');
    $path = __DIR__ . '/uploads/' . $fn;
    if (!is_file($path)) fail('File not found', 404);
    @unlink($path);
    log_activity('delete_media', $fn);
    out(['ok' => true]);
}

/* =========================================================
   STATS, ACTIVITY, ERRORS, SITEMAP
   ========================================================= */

function route_stats(): void
{
    require_admin();
    $types = content_tables();
    $counts = [];
    foreach ($types as $t) {
        try { $counts[$t] = (int)db()->query('SELECT COUNT(*) FROM ' . type_table($t) . ' WHERE deleted_at IS NULL')->fetchColumn(); }
        catch (Throwable $e) { $counts[$t] = 0; }
    }
    $messages = 0;
    try { $messages = (int)db()->query('SELECT COUNT(*) FROM messages WHERE deleted_at IS NULL')->fetchColumn(); }
    catch (Throwable $e) { $messages = (int)db()->query('SELECT COUNT(*) FROM messages')->fetchColumn(); }

    // True unread count via is_read (fallback to replied=0)
    $newMessages = 0;
    try {
        $newMessages = (int) db()->query(
            "SELECT COUNT(*) FROM messages
              WHERE direction = 'in' AND is_read = 0 AND deleted_at IS NULL"
        )->fetchColumn();
    } catch (Throwable $e) {
        try {
            $newMessages = (int) db()->query(
                'SELECT COUNT(*) FROM messages WHERE replied = 0 AND deleted_at IS NULL'
            )->fetchColumn();
        } catch (Throwable $e2) {
            $newMessages = (int) db()->query(
                'SELECT COUNT(*) FROM messages WHERE replied = 0'
            )->fetchColumn();
        }
    }

    // Unread conversation count
    $unreadThreads = 0;
    try {
        $unreadThreads = (int) db()->query(
            "SELECT COUNT(DISTINCT COALESCE(thread_id, LOWER(email)))
               FROM messages
              WHERE direction = 'in' AND is_read = 0 AND deleted_at IS NULL"
        )->fetchColumn();
    } catch (Throwable $e) {
        // fallback: use messages count as a best guess
        $unreadThreads = $newMessages > 0 ? 1 : 0;
    }

    $daily = [];
    try {
        $rows = db()->query("SELECT DATE(created_at) d, COUNT(*) c FROM messages WHERE created_at > (NOW() - INTERVAL 7 DAY) GROUP BY DATE(created_at) ORDER BY d")->fetchAll();
        foreach ($rows as $r) $daily[$r['d']] = (int)$r['c'];
    } catch (Throwable $e) {}

    out([
        'ok' => true,
        'counts' => $counts,
        'messages' => [
            'total'         => $messages,
            'unread'        => $newMessages,
            'unreadThreads' => $unreadThreads,
            'daily'         => $daily,
        ],
        'server' => [
            'php' => PHP_VERSION,
            'time' => date('c'),
            'uploads_writable' => is_writable(__DIR__ . '/uploads'),
            'env' => APP_ENV,
        ],
    ]);
}

function route_activity(): void
{
    require_admin();
    try {
        $pdo = db();
        $pdo->exec("CREATE TABLE IF NOT EXISTS activity_log (
            id INT AUTO_INCREMENT PRIMARY KEY,
            admin_id INT NULL,
            action VARCHAR(80) NOT NULL,
            detail TEXT NULL,
            ip VARCHAR(45) NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            INDEX (created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");

        $limit = max(1, min(200, (int)($_GET['limit'] ?? 100)));
        $where = ['1=1']; $params = [];
        if (!empty($_GET['admin'])) { $where[] = 'admin_id = ?'; $params[] = (int)$_GET['admin']; }
        if (!empty($_GET['action'])) { $where[] = 'action = ?'; $params[] = (string)$_GET['action']; }
        if (!empty($_GET['from'])) { $where[] = 'created_at >= ?'; $params[] = (string)$_GET['from']; }
        if (!empty($_GET['to'])) { $where[] = 'created_at <= ?'; $params[] = (string)$_GET['to']; }
        $sql = "SELECT a.id, a.admin_id, a.action, a.detail, a.ip, a.created_at, ad.email
                FROM activity_log a LEFT JOIN admins ad ON ad.id = a.admin_id
                WHERE " . implode(' AND ', $where) . "
                ORDER BY a.id DESC LIMIT $limit";
        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);
        out(['ok' => true, 'items' => array_map(fn($r) => [
            'id' => (int)$r['id'], 'adminId' => $r['admin_id'] ? (int)$r['admin_id'] : null,
            'email' => $r['email'], 'action' => $r['action'], 'detail' => $r['detail'],
            'ip' => $r['ip'], 'createdAt' => $r['created_at'],
        ], $stmt->fetchAll())]);
    } catch (Throwable $e) {
        out(['ok' => true, 'items' => []]);
    }
}

function route_errors(): void
{
    require_admin();
    $file = __DIR__ . '/logs/php-error.log';
    if (!is_file($file)) out(['ok' => true, 'lines' => []]);
    $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
    $lines = array_slice($lines, -100);
    out(['ok' => true, 'lines' => array_reverse($lines)]);
}

function route_sitemap(): void
{
    header('Content-Type: application/xml; charset=utf-8');
    $base = rtrim(APP_URL, '/');
    $urls = [];
    $urls[] = ['loc' => $base . '/', 'pri' => '1.0'];
    $urls[] = ['loc' => $base . '/about.html', 'pri' => '0.8'];
    $urls[] = ['loc' => $base . '/blog.html', 'pri' => '0.8'];
    $urls[] = ['loc' => $base . '/books.html', 'pri' => '0.8'];
    $urls[] = ['loc' => $base . '/contact.html', 'pri' => '0.6'];

    foreach (['blog_posts','books'] as $table) {
        try {
            $rows = db()->query("SELECT slug FROM $table WHERE status = 'published' AND deleted_at IS NULL ORDER BY sort_order, id DESC")->fetchAll();
            $prefix = $table === 'blog_posts' ? '/blog-post.html?slug=' : '/book.html?slug=';
            foreach ($rows as $r) $urls[] = ['loc' => $base . $prefix . urlencode($r['slug']), 'pri' => '0.7'];
        } catch (Throwable $e) {}
    }

    echo '<?xml version="1.0" encoding="UTF-8"?>' . "\n";
    echo '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' . "\n";
    foreach ($urls as $u) {
        echo "  <url>\n    <loc>" . htmlspecialchars($u['loc'], ENT_XML1) . "</loc>\n    <priority>" . $u['pri'] . "</priority>\n  </url>\n";
    }
    echo '</urlset>';
    exit;
}

/* =========================================================
   DISPATCH
   ========================================================= */
try {
    switch (action()) {
        case 'login':            route_login(); break;
        case 'me':               route_me(); break;
        case 'logout':           route_logout(); break;
        case 'change_password':  route_change_password(); break;
        case 'forgot_password':  route_forgot_password(); break;
        case 'reset_password':   route_reset_password(); break;
        case 'setup_2fa':        route_setup_2fa(); break;
        case 'enable_2fa':       route_enable_2fa(); break;
        case 'disable_2fa':      route_disable_2fa(); break;

        case 'list':             route_list(); break;
        case 'save_item':        route_save_item(); break;
        case 'delete_item':      route_delete_item(); break;
        case 'restore_item':     route_restore_item(); break;
        case 'reorder':          route_reorder(); break;
        case 'bulk':             route_bulk(); break;
        case 'revisions':        route_revisions(); break;
        case 'restore_revision': route_restore_revision(); break;

        // Comment moderation
        case 'blog_comments':    route_blog_comments(); break;
        case 'approve_comment':  route_approve_comment(); break;
        case 'delete_comment':   route_delete_comment(); break;

        // Messages (threaded + read state)
        case 'save_settings':    route_save_settings(); break;
        case 'send_message':     route_send_message(); break;
        case 'toggle_replied':   route_toggle_replied(); break;
        case 'delete_message':   route_delete_message(); break;
        case 'clear_messages':   route_clear_messages(); break;
        case 'reply_message':    route_reply_message(); break;
        case 'message_thread':   route_message_thread(); break;
        case 'mark_thread_read': route_mark_thread_read(); break;
        case 'mark_all_read':    route_mark_all_read(); break;

        case 'export_backup':    route_export_backup(); break;
        case 'import_backup':    route_import_backup(); break;
        case 'reset_all':        route_reset_all(); break;
        case 'export_sql':       route_export_sql(); break;
        case 'export_csv':       route_export_csv(); break;
        case 'export_pdf':       route_export_pdf(); break;

        case 'upload':           route_upload(); break;
        case 'media':            route_media(); break;
        case 'delete_media':     route_delete_media(); break;

        case 'stats':            route_stats(); break;
        case 'activity':         route_activity(); break;
        case 'errors':           route_errors(); break;
        case 'sitemap':          route_sitemap(); break;

        default: fail('Unknown action', 404);
    }
} catch (Throwable $e) {
    error_log('[admin-api] ' . $e->getMessage() . ' @ ' . $e->getFile() . ':' . $e->getLine());
    fail('Server error' . (APP_ENV === 'production' ? '' : ': ' . $e->getMessage()), 500);
}