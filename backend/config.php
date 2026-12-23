<?php
/**
 * config.php — Success Mindset (Railway, direct PDO)
 * Save as UTF-8 WITHOUT BOM. Nothing before <?php (no space, no newline).
 */

if (ob_get_level() === 0) {
    ob_start();
}

// =====================================================
// APP
// =====================================================
define('APP_ENV',  'production');
define('APP_NAME', 'Success Mindset');
define('APP_URL',  'https://successmindset-production.up.railway.app');

// =====================================================
// DATABASE (Railway MySQL — public proxy)
// =====================================================
define('DB_HOST', 'hayabusa.proxy.rlwy.net');
define('DB_PORT', 13119);
define('DB_NAME', 'railway');
define('DB_USER', 'root');
define('DB_PASS', 'FcAsVKpROHDbldOpJHYDwkTtLapUMqjj');
define('DB_CHARSET', 'utf8mb4');

// =====================================================
// MAIL
// =====================================================
define('MAIL_FROM',      'noreply@yourdomain.com');
define('MAIL_FROM_NAME', 'Success Mindset');
define('MAIL_REPLY_TO',  'wycliffmakakala@gmail.com');
define('SMTP_HOST',      '');
define('SMTP_PORT',      587);
define('SMTP_USER',      '');
define('SMTP_PASS',      '');
define('SMTP_SECURE',    'tls');

// =====================================================
// SECURITY
// =====================================================
define('SESSION_IDLE_SECONDS', 60 * 60 * 2);
define('UPLOAD_MAX_MB',        10);
define('UPLOAD_MAX_WIDTH',     1600);
define('LOGIN_MAX_ATTEMPTS',   5);
define('LOGIN_LOCKOUT_MIN',    15);
define('ADMIN_EMAIL',          'wycliffmakakala@gmail.com');

// =====================================================
// ERROR HANDLING
// =====================================================
error_reporting(E_ALL);
ini_set('display_errors', APP_ENV === 'production' ? '0' : '1');
ini_set('log_errors', '1');

$logDir = __DIR__ . '/logs';
if (!is_dir($logDir)) {
    @mkdir($logDir, 0755, true);
}
ini_set('error_log', $logDir . '/php-error.log');

// =====================================================
// PDO CONNECTION
// =====================================================
function db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $dsn = sprintf(
        'mysql:host=%s;port=%d;dbname=%s;charset=%s',
        DB_HOST, DB_PORT, DB_NAME, DB_CHARSET
    );

    try {
        $pdo = new PDO($dsn, DB_USER, DB_PASS, [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
            PDO::ATTR_TIMEOUT            => 10,
        ]);
    } catch (PDOException $e) {
        error_log('[DB CONNECTION] ' . $e->getMessage());

        if (!headers_sent()) {
            http_response_code(500);
            header('Content-Type: application/json; charset=utf-8');
        }
        echo json_encode([
            'ok'    => false,
            'error' => 'Database connection failed',
        ]);
        exit;
    }

    return $pdo;
}

// =====================================================
// JSON RESPONSE
// =====================================================
function json_out(array $data, int $code = 200): void
{
    if (!headers_sent()) {
        http_response_code($code);
        header('Content-Type: application/json; charset=utf-8');
        header('X-Content-Type-Options: nosniff');
    }
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

// =====================================================
// SETTINGS
// =====================================================
function settings_all(): array
{
    static $cache = null;
    if ($cache !== null) {
        return $cache;
    }
    $cache = [];
    try {
        $stmt = db()->query('SELECT setting_key, setting_value FROM settings');
        foreach ($stmt->fetchAll() as $row) {
            $cache[$row['setting_key']] = $row['setting_value'];
        }
    } catch (Throwable $e) {
        error_log('[SETTINGS] ' . $e->getMessage());
    }
    return $cache;
}

// =====================================================
// MAIL
// =====================================================
function send_mail(string $to, string $subject, string $body, string $replyTo = ''): bool
{
    $headers   = [];
    $headers[] = 'From: ' . MAIL_FROM_NAME . ' <' . MAIL_FROM . '>';
    $headers[] = 'Reply-To: ' . ($replyTo ?: MAIL_REPLY_TO);
    $headers[] = 'MIME-Version: 1.0';
    $headers[] = 'Content-Type: text/plain; charset=UTF-8';

    if (SMTP_HOST && SMTP_USER) {
        return smtp_send($to, $subject, $body, $headers);
    }
    return @mail($to, $subject, $body, implode("\r\n", $headers));
}

function smtp_send(string $to, string $subject, string $body, array $headers): bool
{
    $sock = null;
    try {
        $host   = SMTP_HOST;
        $port   = SMTP_PORT;
        $secure = strtolower(SMTP_SECURE);

        $sock = @fsockopen(
            ($secure === 'ssl' ? 'ssl://' : '') . $host,
            $port, $errno, $errstr, 10
        );
        if (!$sock) {
            error_log('[SMTP] Connection failed: ' . $errstr);
            return false;
        }

        $read = function () use ($sock): string {
            $response = '';
            do {
                $line = fgets($sock, 515);
                if ($line === false) break;
                $response .= $line;
            } while (strlen($line) >= 4 && $line[3] === '-');
            return $response;
        };

        $command = function (string $cmd) use ($sock, $read): string {
            fwrite($sock, $cmd . "\r\n");
            return $read();
        };

        $read();
        $command('EHLO ' . ($_SERVER['SERVER_NAME'] ?? 'localhost'));

        if ($secure === 'tls') {
            $resp = $command('STARTTLS');
            if (strpos($resp, '220') !== 0) {
                throw new RuntimeException('SMTP STARTTLS failed');
            }
            if (stream_socket_enable_crypto($sock, true, STREAM_CRYPTO_METHOD_TLS_CLIENT) !== true) {
                throw new RuntimeException('SMTP TLS negotiation failed');
            }
            $command('EHLO ' . ($_SERVER['SERVER_NAME'] ?? 'localhost'));
        }

        $command('AUTH LOGIN');
        $command(base64_encode(SMTP_USER));
        $command(base64_encode(SMTP_PASS));
        $command('MAIL FROM:<' . MAIL_FROM . '>');
        $command('RCPT TO:<' . $to . '>');
        $command('DATA');

        $data = 'Subject: ' . $subject . "\r\n";
        foreach ($headers as $h) {
            $data .= $h . "\r\n";
        }
        $body = str_replace(["\r\n", "\r", "\n"], "\r\n", $body);
        $body = preg_replace('/^\./m', '..', $body);
        $data .= "\r\n" . $body . "\r\n.\r\n";

        fwrite($sock, $data);
        $resp = $read();
        $command('QUIT');
        fclose($sock);

        return strpos($resp, '250') === 0;
    } catch (Throwable $e) {
        error_log('[SMTP] ' . $e->getMessage());
        if (is_resource($sock)) fclose($sock);
        return false;
    }
}