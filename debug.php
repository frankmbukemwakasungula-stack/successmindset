<?php
require_once __DIR__ . '/config.php';
header('Content-Type: text/plain');

echo "Loaded config: " . __DIR__ . "/config.php\n";
echo "DB_HOST = " . DB_HOST . "\n";
echo "DB_NAME = " . DB_NAME . "\n";
echo "DB_USER = " . DB_USER . "\n";
echo "DB_PASS = " . (DB_PASS === '' ? '(empty)' : '(set)' ) . "\n\n";

foreach (['127.0.0.1', 'localhost', '::1'] as $host) {
    try {
        $dsn = sprintf('mysql:host=%s;dbname=%s;charset=%s', $host, DB_NAME, DB_CHARSET);
        $pdo = new PDO($dsn, DB_USER, DB_PASS, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        $v = $pdo->query('SELECT VERSION()')->fetchColumn();
        echo "✔ $host → MySQL $v\n";
    } catch (Throwable $e) {
        echo "✘ $host → " . $e->getMessage() . "\n";
    }
}