<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';

/**
 * GET about.php
 * Returns:
 *   {
 *     collections: { values: [...], audience: [...] },
 *     settings: { tagline, email, phone, whatsapp, mission, vision,
 *                 founderPhoto, ...socials }
 *   }
 */

header('Content-Type: application/json; charset=utf-8');

try {
    $out = [
        'collections' => [],
        'settings'    => [],
    ];

    $out['collections']['values'] = array_map(
        fn(array $r) => [
            'slug'  => $r['slug'],
            'title' => $r['title'],
            'desc'  => $r['desc'],
        ],
        db()->query(
            'SELECT slug, title, `desc` FROM `values`
             WHERE status = "published" ORDER BY sort_order, id'
        )->fetchAll()
    );

    $out['collections']['audience'] = array_map(
        fn(array $r) => [
            'slug'  => $r['slug'],
            'title' => $r['title'],
            'label' => $r['label'],
            'desc'  => $r['desc'],
            'link'  => $r['link'] !== '' ? $r['link'] : 'contact.html',
        ],
        db()->query(
            'SELECT slug, title, label, `desc`, link FROM audience
             WHERE status = "published" ORDER BY sort_order, id'
        )->fetchAll()
    );

    $out['settings'] = settings_all();

    json_out($out);

} catch (Throwable $e) {
    json_out(['error' => 'Server error', 'detail' => $e->getMessage()], 500);
}