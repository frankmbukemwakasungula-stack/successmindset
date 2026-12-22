<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';

/**
 * GET contact.php
 * Returns: { settings: { ... } }
 * Derives `whatsappNumber` from `phone` if not explicitly set.
 */

header('Content-Type: application/json; charset=utf-8');

try {
    $settings = settings_all();

    if (empty($settings['whatsappNumber'])) {
        $digits = preg_replace('/\D+/', '', (string)($settings['phone'] ?? ''));
        $settings['whatsappNumber'] = $digits !== '' ? $digits : '';
    }

    json_out(['settings' => $settings]);

} catch (Throwable $e) {
    json_out(['error' => 'Server error', 'detail' => $e->getMessage()], 500);
}