<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';

/**
 * GET events.php
 * Returns:
 *   {
 *     collections: {
 *       events: [ { title, type, date, loc, desc, image }, ... ]
 *     },
 *     settings: { tagline, email, phone, ...socials }
 *   }
 */

header('Content-Type: application/json; charset=utf-8');

try {
    $out = [
        'collections' => [],
        'settings'    => [],
    ];

    $stmt = db()->prepare(
        'SELECT slug, title, data
         FROM content
         WHERE collection = ? AND status = "published"
         ORDER BY sort_order, id DESC'
    );
    $stmt->execute(['events']);

    foreach ($stmt->fetchAll() as $r) {
        $item = json_decode($r['data'], true);
        if (!is_array($item)) $item = [];

        $item['slug']  = $r['slug'];
        $item['title'] = $r['title'];

        if (!isset($item['desc']))  $item['desc']  = $item['description'] ?? '';
        if (!isset($item['image'])) $item['image'] = $item['img'] ?? ($item['cover'] ?? '');
        if (!isset($item['type']))  $item['type']  = 'Upcoming';
        if (!isset($item['date']))  $item['date']  = '';
        if (!isset($item['loc']))   $item['loc']   = '';

        $out['collections']['events'][] = $item;
    }

    /* Settings */
    foreach (db()->query('SELECT k, v FROM settings') as $r) {
        $out['settings'][$r['k']] = $r['v'];
    }

    json_out($out);

} catch (Throwable $e) {
    json_out(['error' => 'Server error', 'detail' => $e->getMessage()], 500);
}