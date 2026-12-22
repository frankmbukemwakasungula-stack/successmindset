<?php
declare(strict_types=1);

/**
 * config.php — production configuration
 */

define('APP_ENV', getenv('APP_ENV') ?: 'production');
define('APP_NAME', 'Success Mindset');
define('APP_URL', getenv('SITE_URL') ?: 'http://successmindset-production.up.railway.appt');

// ---- DB ----
define('DB_HOST', getenv('DB_HOST') ?: 'hayabusa.proxy.rlwy.net');
define('DB_NAME', getenv('DB_NAME') ?: 'railway');
define('DB_USER', getenv('DB_USER') ?: 'root');
define('DB_PASS', getenv('DB_PASS') ?: 'FcAsVKpROHDbldOpJHYDwkTtLapUMqjj');
define('DB_CHARSET', 'utf8mb4');

// ---- Mail (fill in for SMTP reply) ----
define('MAIL_FROM',      'noreply@yourdomain.com');
define('MAIL_FROM_NAME', 'Success Mindset');
define('MAIL_REPLY_TO',  'wycliffmakakala@gmail.com');
// SMTP creds (optional; if unset, uses PHP mail())
define('SMTP_HOST', getenv('SMTP_HOST') ?: '');
define('SMTP_PORT', (int)(getenv('SMTP_PORT') ?: 587));
define('SMTP_USER', getenv('SMTP_USER') ?: '');
define('SMTP_PASS', getenv('SMTP_PASS') ?: '');
define('SMTP_SECURE', getenv('SMTP_SECURE') ?: 'tls'); // tls|ssl|''

// ---- Security ----
define('SESSION_IDLE_SECONDS', 60 * 60 * 2);      // 2h idle logout
define('UPLOAD_MAX_MB', 10);
define('UPLOAD_MAX_WIDTH', 1600);
define('LOGIN_MAX_ATTEMPTS', 5);
define('LOGIN_LOCKOUT_MIN', 15);
define('ADMIN_EMAIL', 'wycliffmakakala@gmail.com');

error_reporting(E_ALL);
ini_set('display_errors', APP_ENV === 'production' ? '0' : '1');
ini_set('log_errors', '1');

$logDir = __DIR__ . '/logs';
if (!is_dir($logDir)) @mkdir($logDir, 0755, true);
ini_set('error_log', $logDir . '/php-error.log');

/* =========================================================
   PDO
   ========================================================= */
function db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) return $pdo;
    $dsn = sprintf('mysql:host=%s;dbname=%s;charset=%s', DB_HOST, DB_NAME, DB_CHARSET);
    try {
        $pdo = new PDO($dsn, DB_USER, DB_PASS, [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
        ]);
    } catch (PDOException $e) {
        error_log('[DB] ' . $e->getMessage());
        http_response_code(500);
        header('Content-Type: application/json');
        echo json_encode(['ok' => false, 'error' => APP_ENV === 'production' ? 'Database connection failed' : $e->getMessage()]);
        exit;
    }
    return $pdo;
}

/* =========================================================
   JSON output
   ========================================================= */
function json_out(array $data, int $code = 200): void
{
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

/* =========================================================
   Settings cache
   ========================================================= */
function settings_all(): array
{
    static $cache = null;
    if ($cache !== null) return $cache;
    $cache = [];
    try {
        foreach (db()->query('SELECT k, v FROM settings')->fetchAll() as $r) {
            $cache[$r['k']] = $r['v'];
        }
    } catch (Throwable $e) {}
    return $cache;
}

/* =========================================================
   Email helper
   ========================================================= */
function send_mail(string $to, string $subject, string $body, string $replyTo = ''): bool
{
    $headers = [];
    $headers[] = 'From: ' . MAIL_FROM_NAME . ' <' . MAIL_FROM . '>';
    $headers[] = 'Reply-To: ' . ($replyTo ?: MAIL_REPLY_TO);
    $headers[] = 'MIME-Version: 1.0';
    $headers[] = 'Content-Type: text/plain; charset=UTF-8';

    if (SMTP_HOST && SMTP_USER) {
        return smtp_send($to, $subject, $body, $headers);
    }
    return @mail($to, $subject, $body, implode("\r\n", $headers));
}

/**
 * Minimal SMTP client (no dependencies). Falls back to mail() on error.
 */
function smtp_send(string $to, string $subject, string $body, array $headers): bool
{
    try {
        $host = SMTP_HOST;
        $port = SMTP_PORT;
        $secure = strtolower(SMTP_SECURE);
        $sock = @fsockopen(($secure === 'ssl' ? 'ssl://' : '') . $host, $port, $e1, $e2, 10);
        if (!$sock) return @mail($to, $subject, $body, implode("\r\n", $headers));

        $read = fn() => fgets($sock, 515);
        $cmd  = function (string $c) use ($sock, $read) {
            fwrite($sock, $c . "\r\n");
            return $read();
        };

        $read();
        $cmd('EHLO ' . ($_SERVER['SERVER_NAME'] ?? 'localhost'));
        if ($secure === 'tls') {
            $cmd('STARTTLS');
            stream_socket_enable_crypto($sock, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
            $cmd('EHLO ' . ($_SERVER['SERVER_NAME'] ?? 'localhost'));
        }
        $cmd('AUTH LOGIN');
        $cmd(base64_encode(SMTP_USER));
        $cmd(base64_encode(SMTP_PASS));
        $cmd('MAIL FROM:<' . MAIL_FROM . '>');
        $cmd('RCPT TO:<' . $to . '>');
        $cmd('DATA');

        $data = 'Subject: ' . $subject . "\r\n";
        foreach ($headers as $h) if (!stripos($h, 'Subject:') === 0) $data .= $h . "\r\n";
        $data .= "\r\n" . str_replace("\n", "\r\n", $body) . "\r\n.\r\n";
        fwrite($sock, $data);
        $read();
        $cmd('QUIT');
        fclose($sock);
        return true;
    } catch (Throwable $e) {
        error_log('[SMTP] ' . $e->getMessage());
        return @mail($to, $subject, $body, implode("\r\n", $headers));
    }
}