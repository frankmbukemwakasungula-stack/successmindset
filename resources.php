<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';

/**
 * GET resources.php
 * Returns: { videos, banners, resources, settings }
 */

header('Content-Type: application/json; charset=utf-8');

try {
    $out = [
        'videos'    => [],
        'banners'   => [],
        'resources' => [],
        'settings'  => [],
    ];

    /* videos */
    $rows = db()->query(
        'SELECT slug, title, video_id, `desc`
         FROM videos WHERE status = "published"
         ORDER BY sort_order, id'
    )->fetchAll();

    foreach ($rows as $r) {
        if (empty($r['video_id'])) continue; // videoId required
        $out['videos'][] = [
            'slug'    => $r['slug'],
            'title'   => $r['title'],
            'videoId' => $r['video_id'],
            'desc'    => $r['desc'],
        ];
    }

    /* banners */
    $rows = db()->query(
        'SELECT slug, title, label, img, link
         FROM banners WHERE status = "published"
         ORDER BY sort_order, id'
    )->fetchAll();

    foreach ($rows as $r) {
        $out['banners'][] = [
            'slug'  => $r['slug'],
            'title' => $r['title'],
            'label' => $r['label'] !== '' ? $r['label'] : $r['title'],
            'img'   => $r['img'],
            'link'  => $r['link'] !== '' ? $r['link'] : '#',
        ];
    }

    /* resources */
    $rows = db()->query(
        'SELECT slug, title, tag, img, `desc`
         FROM resources WHERE status = "published"
         ORDER BY sort_order, id'
    )->fetchAll();

    foreach ($rows as $r) {
        $out['resources'][] = [
            'slug'  => $r['slug'],
            'title' => $r['title'],
            'tag'   => $r['tag'],
            'img'   => $r['img'],
            'desc'  => $r['desc'],
        ];
    }

    $out['settings'] = settings_all();

    json_out($out);

} catch (Throwable $e) {
    json_out(['error' => 'Server error', 'detail' => $e->getMessage()], 500);
}