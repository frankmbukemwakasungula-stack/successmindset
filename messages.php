<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';

/**
 * POST messages.php
 * Body: { name, email, phone?, interest?, message, website? }
 *
 * Public endpoint — protects against spam via:
 *   - honeypot field ("website" must be empty)
 *   - per-IP rate limit (5 per hour)
 *   - input validation
 */

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    json_out(['error' => 'POST required'], 405);
}

/* ---------- parse body ---------- */
$raw = file_get_contents('php://input');
$in  = $raw ? json_decode($raw, true) : [];
if (!is_array($in)) $in = $_POST ?: [];

/* ---------- honeypot ---------- */
if (!empty($in['website'])) {
    // Silently pretend success — bots fill this field, humans don't
    json_out(['ok' => true]);
}

/* ---------- rate limit per IP ---------- */
function client_ip(): string
{
    foreach (['HTTP_CF_CONNECTING_IP','HTTP_X_FORWARDED_FOR','REMOTE_ADDR'] as $k) {
        if (!empty($_SERVER[$k])) return trim(explode(',', (string)$_SERVER[$k])[0]);
    }
    return '0.0.0.0';
}

try {
    $pdo = db();
    $pdo->exec("CREATE TABLE IF NOT EXISTS contact_rate (
        id INT AUTO_INCREMENT PRIMARY KEY,
        ip VARCHAR(45) NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX (ip, created_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4");

    $stmt = $pdo->prepare(
        'SELECT COUNT(*) FROM contact_rate
         WHERE ip = ? AND created_at > (NOW() - INTERVAL 1 HOUR)'
    );
    $stmt->execute([client_ip()]);
    if ((int)$stmt->fetchColumn() >= 5) {
        json_out(['error' => 'Too many messages. Please try again later.'], 429);
    }
    $pdo->prepare('INSERT INTO contact_rate (ip) VALUES (?)')->execute([client_ip()]);
} catch (Throwable $e) {
    // Rate limit table error shouldn't block the message — continue
}

/* ---------- validate ---------- */
$name     = trim((string)($in['name'] ?? ''));
$email    = trim((string)($in['email'] ?? ''));
$phone    = trim((string)($in['phone'] ?? ''));
$interest = trim((string)($in['interest'] ?? 'General Enquiry'));
$message  = trim((string)($in['message'] ?? ''));

if ($name === '' || $email === '' || $message === '') {
    json_out(['error' => 'Name, email and message are required.'], 400);
}
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    json_out(['error' => 'Please provide a valid email address.'], 400);
}
if (strlen($message) > 5000) {
    json_out(['error' => 'Message is too long (max 5000 characters).'], 400);
}

/* ---------- insert ---------- */
try {
    $pdo = db();
    $stmt = $pdo->prepare(
        'INSERT INTO messages (name, email, phone, interest, message)
         VALUES (?, ?, ?, ?, ?)'
    );
    $stmt->execute([$name, $email, $phone, $interest, $message]);
    $id = (int)$pdo->lastInsertId();

    /* ---------- optional: notify admin ---------- */
    if (function_exists('send_mail')) {
        $adminEmail = defined('ADMIN_EMAIL') ? ADMIN_EMAIL : '';
        if ($adminEmail) {
            $subject = "New enquiry: $interest";
            $body = "You received a new message.\n\n"
                  . "Name:    $name\n"
                  . "Email:   $email\n"
                  . "Phone:   $phone\n"
                  . "Interest: $interest\n\n"
                  . "Message:\n$message";
            @send_mail($adminEmail, $subject, $body, $email);
        }
    }

    json_out(['ok' => true, 'id' => $id]);

} catch (Throwable $e) {
    error_log('[messages] ' . $e->getMessage());
    json_out(['error' => 'Could not save message. Please try again.'], 500);
}