<?php
declare(strict_types=1);

/**
 * config.php — 13-table endpoint set
 * Defines: db(), json_out(), settings_all()
 *
 * Local (WAMP) defaults are used unless env vars are set.
 * On Railway, set MYSQLHOST / MYSQLUSER / MYSQLPASSWORD / MYSQLDATABASE
 * in the service Variables panel — no code change needed.
 */

/* ---------- Debug flag ---------- */
define('APP_DEBUG', filter_var(getenv('APP_DEBUG') ?: 'false', FILTER_VALIDATE_BOOLEAN));

ini_set('display_errors', APP_DEBUG ? '1' : '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

/* ---------- Database credentials ---------- */
define('DB_HOST',    getenv('MYSQLHOST')     ?: '127.0.0.1');
define('DB_NAME',    getenv('MYSQLDATABASE') ?: 'success_mindset');
define('DB_USER',    getenv('MYSQLUSER')     ?: 'root');
define('DB_PASS',    getenv('MYSQLPASSWORD') ?: 'mbuke80808080');
define('DB_CHARSET', 'utf8mb4');
define('DB_PORT',    getenv('MYSQLPORT')     ?: '3306');

/* ---------- CORS (optional — set FRONTEND_ORIGIN to enable) ---------- */
$origin = getenv('FRONTEND_ORIGIN') ?: '';
if ($origin !== '') {
    header('Access-Control-Allow-Origin: ' . $origin);
    header('Access-Control-Allow-Credentials: true');
    header('Access-Control-Allow-Headers: Content-Type');
    header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'OPTIONS') {
        http_response_code(204);
        exit;
    }
}

/* ---------- DB singleton ---------- */
function db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) return $pdo;

    $dsn = sprintf(
        'mysql:host=%s;port=%s;dbname=%s;charset=%s',
        DB_HOST, DB_PORT, DB_NAME, DB_CHARSET
    );

    try {
        $pdo = new PDO($dsn, DB_USER, DB_PASS, [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false,
        ]);
    } catch (PDOException $e) {
        if (APP_DEBUG) {
            // In debug mode, surface the real reason
            http_response_code(500);
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode([
                'error'  => 'Database connection failed',
                'detail' => $e->getMessage(),
                'dsn'    => sprintf('mysql:host=%s;port=%s;dbname=%s', DB_HOST, DB_PORT, DB_NAME),
                'user'   => DB_USER,
            ], JSON_PRETTY_PRINT);
            exit;
        }
        throw $e;
    }

    return $pdo;
}

/* ---------- JSON response helper ---------- */
function json_out($data, int $status = 200): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    echo json_encode(
        $data,
        JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT
    );
    exit;
}

/* ---------- Settings helper ---------- */
function settings_all(): array
{
    $s = [];
    foreach (db()->query('SELECT k, v FROM settings') as $r) {
        $s[$r['k']] = $r['v'];
    }
    return $s;
}