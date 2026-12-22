<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';

/**
 * GET contact.php  → { settings: {...} }
 * (For filling data-sm and data-sm-social attributes)
 */

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');

try {
    $settings = settings_all();
    json_out([
        'settings' => $settings,
    ]);
} catch (Throwable $e) {
    json_out(['error' => 'Server error', 'detail' => $e->getMessage()], 500);
}