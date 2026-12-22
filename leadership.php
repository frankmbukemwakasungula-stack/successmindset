<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';

/**
 * GET leadership.php
 * Returns everything the leadership page needs:
 * {
 *   collections: {
 *     principles: [...],
 *     values:     [...]
 *   },
 *   settings: { tagline, logo, ...social links }
 * }
 */

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');

try {
    $out = [
        'collections' => [],
        'settings'    => [],
    ];

    /* ---------- principles ---------- */
    $out['collections']['principles'] = array_map(
        static fn(array $r): array => [
            'slug'  => (string)($r['slug']  ?? ''),
            'title' => (string)($r['title'] ?? ''),
            'desc'  => (string)($r['desc']  ?? ''),
        ],
        db()->query(
            "SELECT slug, title, `desc` FROM principles
             WHERE status = 'published'
             ORDER BY sort_order, id"
        )->fetchAll()
    );

    /* ---------- values ---------- */
    $out['collections']['values'] = array_map(
        static fn(array $r): array => [
            'slug'  => (string)($r['slug']  ?? ''),
            'title' => (string)($r['title'] ?? ''),
            'desc'  => (string)($r['desc']  ?? ''),
        ],
        db()->query(
            "SELECT slug, title, `desc` FROM `values`
             WHERE status = 'published'
             ORDER BY sort_order, id"
        )->fetchAll()
    );

    /* ---------- settings ---------- */
    $out['settings'] = settings_all();

    json_out($out);

} catch (Throwable $e) {
    json_out(['error' => 'Server error', 'detail' => $e->getMessage()], 500);
}