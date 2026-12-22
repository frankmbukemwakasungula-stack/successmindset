
<?php


/**
 * config.php — Success Mindset Production Configuration
 * Platform: Railway
 * PHP: 8.3+
 * Database: MySQL 8
 */

define('APP_ENV', getenv('APP_ENV') ?: 'production');
define('APP_NAME', 'Success Mindset');

define(
    'APP_URL',
    rtrim(
        getenv('SITE_URL') ?: 'https://successmindset-production.up.railway.app',
        '/'
    )
);

// =====================================================
// DATABASE CONFIGURATION
// =====================================================

// Prefer Railway private-network variables.
// Public DB_HOST / DB_PORT are fallback options.

define(
    'DB_HOST',
    getenv('MYSQLHOST') ?: getenv('DB_HOST') ?: 'localhost'
);

define(
    'DB_PORT',
    (int)(getenv('MYSQLPORT') ?: getenv('DB_PORT') ?: 3306)
);

define(
    'DB_NAME',
    getenv('MYSQLDATABASE') ?: getenv('DB_NAME') ?: 'railway'
);

define(
    'DB_USER',
    getenv('MYSQLUSER') ?: getenv('DB_USER') ?: 'root'
);

define(
    'DB_PASS',
    getenv('MYSQLPASSWORD') ?: getenv('DB_PASS') ?: ''
);

define('DB_CHARSET', 'utf8mb4');

// =====================================================
// MAIL CONFIGURATION
// =====================================================

define('MAIL_FROM', getenv('MAIL_FROM') ?: 'noreply@yourdomain.com');

define(
    'MAIL_FROM_NAME',
    getenv('MAIL_FROM_NAME') ?: 'Success Mindset'
);

define(
    'MAIL_REPLY_TO',
    getenv('MAIL_REPLY_TO') ?: 'wycliffmakakala@gmail.com'
);

define('SMTP_HOST', getenv('SMTP_HOST') ?: '');

define(
    'SMTP_PORT',
    (int)(getenv('SMTP_PORT') ?: 587)
);

define('SMTP_USER', getenv('SMTP_USER') ?: '');
define('SMTP_PASS', getenv('SMTP_PASS') ?: '');

define(
    'SMTP_SECURE',
    getenv('SMTP_SECURE') ?: 'tls'
);

// =====================================================
// SECURITY CONFIGURATION
// =====================================================

define('SESSION_IDLE_SECONDS', 60 * 60 * 2);
define('UPLOAD_MAX_MB', 10);
define('UPLOAD_MAX_WIDTH', 1600);
define('LOGIN_MAX_ATTEMPTS', 5);
define('LOGIN_LOCKOUT_MIN', 15);

define(
    'ADMIN_EMAIL',
    getenv('ADMIN_EMAIL') ?: 'wycliffmakakala@gmail.com'
);

// =====================================================
// ERROR HANDLING
// =====================================================

error_reporting(E_ALL);

ini_set(
    'display_errors',
    APP_ENV === 'production' ? '0' : '1'
);

ini_set('log_errors', '1');

$logDir = __DIR__ . '/logs';

if (!is_dir($logDir)) {
    @mkdir($logDir, 0755, true);
}

ini_set('error_log', $logDir . '/php-error.log');

// =====================================================
// PDO DATABASE CONNECTION
// =====================================================

function db(): PDO
{
    static $pdo = null;

    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $dsn = sprintf(
        'mysql:host=%s;port=%d;dbname=%s;charset=%s',
        DB_HOST,
        DB_PORT,
        DB_NAME,
        DB_CHARSET
    );

    try {
        $pdo = new PDO(
            $dsn,
            DB_USER,
            DB_PASS,
            [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,

                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,

                PDO::ATTR_EMULATE_PREPARES => false,

                PDO::ATTR_TIMEOUT => 10,
            ]
        );

    } catch (PDOException $e) {

        error_log('[DB CONNECTION] ' . $e->getMessage());

        http_response_code(500);

        header('Content-Type: application/json; charset=utf-8');

        echo json_encode([
            'ok' => false,
            'error' => 'Database connection failed'
        ]);

        exit;
    }

    return $pdo;
}

// =====================================================
// JSON RESPONSE HELPER
// =====================================================

function json_out(array $data, int $code = 200): void
{
    http_response_code($code);

    header('Content-Type: application/json; charset=utf-8');

    header('X-Content-Type-Options: nosniff');

    echo json_encode(
        $data,
        JSON_UNESCAPED_UNICODE |
        JSON_UNESCAPED_SLASHES
    );

    exit;
}

// =====================================================
// WEBSITE SETTINGS
// Database columns: setting_key, setting_value
// =====================================================

function settings_all(): array
{
    static $cache = null;

    if ($cache !== null) {
        return $cache;
    }

    $cache = [];

    try {

        $stmt = db()->query(
            'SELECT setting_key, setting_value FROM settings'
        );

        foreach ($stmt->fetchAll() as $row) {

            $cache[$row['setting_key']] = $row['setting_value'];
        }

    } catch (Throwable $e) {

        error_log('[SETTINGS] ' . $e->getMessage());
    }

    return $cache;
}

// =====================================================
// EMAIL HELPER
// =====================================================

function send_mail(
    string $to,
    string $subject,
    string $body,
    string $replyTo = ''
): bool {

    $headers = [];

    $headers[] = 'From: ' . MAIL_FROM_NAME . ' <' . MAIL_FROM . '>';

    $headers[] = 'Reply-To: ' . ($replyTo ?: MAIL_REPLY_TO);

    $headers[] = 'MIME-Version: 1.0';

    $headers[] = 'Content-Type: text/plain; charset=UTF-8';

    if (SMTP_HOST && SMTP_USER) {

        return smtp_send(
            $to,
            $subject,
            $body,
            $headers
        );
    }

    return @mail(
        $to,
        $subject,
        $body,
        implode("\r\n", $headers)
    );
}

// =====================================================
// SMTP CLIENT
// =====================================================

function smtp_send(
    string $to,
    string $subject,
    string $body,
    array $headers
): bool {

    $sock = null;

    try {

        $host = SMTP_HOST;
        $port = SMTP_PORT;
        $secure = strtolower(SMTP_SECURE);

        $sock = @fsockopen(
            ($secure === 'ssl' ? 'ssl://' : '') . $host,
            $port,
            $errorCode,
            $errorMessage,
            10
        );

        if (!$sock) {

            error_log('[SMTP] Connection failed: ' . $errorMessage);

            return false;
        }

        $read = function () use ($sock): string {

            $response = '';

            do {

                $line = fgets($sock, 515);

                if ($line === false) {
                    break;
                }

                $response .= $line;

            } while (strlen($line) >= 4 && $line[3] === '-');

            return $response;
        };

        $command = function (string $cmd) use ($sock, $read): string {

            fwrite($sock, $cmd . "\r\n");

            return $read();
        };

        $read();

        $command(
            'EHLO ' . ($_SERVER['SERVER_NAME'] ?? 'localhost')
        );

        if ($secure === 'tls') {

            $response = $command('STARTTLS');

            if (strpos($response, '220') !== 0) {
                throw new RuntimeException('SMTP STARTTLS failed');
            }

            $crypto = stream_socket_enable_crypto(
                $sock,
                true,
                STREAM_CRYPTO_METHOD_TLS_CLIENT
            );

            if ($crypto !== true) {
                throw new RuntimeException('SMTP TLS negotiation failed');
            }

            $command(
                'EHLO ' . ($_SERVER['SERVER_NAME'] ?? 'localhost')
            );
        }

        $command('AUTH LOGIN');
        $command(base64_encode(SMTP_USER));
        $command(base64_encode(SMTP_PASS));

        $command('MAIL FROM:<' . MAIL_FROM . '>');
        $command('RCPT TO:<' . $to . '>');
        $command('DATA');

        $data = 'Subject: ' . $subject . "\r\n";

        foreach ($headers as $header) {
            $data .= $header . "\r\n";
        }

        $body = str_replace(
            ["\r\n", "\r", "\n"],
            "\r\n",
            $body
        );

        $body = preg_replace('/^\./m', '..', $body);

        $data .= "\r\n" . $body . "\r\n.\r\n";

        fwrite($sock, $data);

        $response = $read();

        $command('QUIT');

        fclose($sock);

        return strpos($response, '250') === 0;

    } catch (Throwable $e) {

        error_log('[SMTP] ' . $e->getMessage());

        if (is_resource($sock)) {
            fclose($sock);
        }

        return false;
    }
}
