<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';

/**
 * GET programs.php
 * Returns:
 *   {
 *     collections: { programs: [...], principles: [...], audience: [...] },
 *     settings: { ... }
 *   }
 */

header('Content-Type: application/json; charset=utf-8');

try {
    $out = [
        'collections' => [],
        'settings'    => [],
    ];

    $out['collections']['programs'] = array_map(
        fn(array $r) => [
            'slug'  => $r['slug'],
            'title' => $r['title'],
            'img'   => $r['img'],
            'desc'  => $r['desc'],
        ],
        db()->query(
            'SELECT slug, title, img, `desc` FROM programs
             WHERE status = "published" ORDER BY sort_order, id'
        )->fetchAll()
    );

    $out['collections']['principles'] = array_map(
        fn(array $r) => [
            'slug'  => $r['slug'],
            'title' => $r['title'],
            'desc'  => $r['desc'],
        ],
        db()->query(
            'SELECT slug, title, `desc` FROM principles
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