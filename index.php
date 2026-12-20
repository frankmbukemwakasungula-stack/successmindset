<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';

/**
 * GET index.php
 * Returns everything the homepage needs:
 * {
 *   collections: {
 *     videos, banners, programs, books, blog, stories, events,
 *     resources, principles, values, audience, media
 *   },
 *   settings: { tagline, email, phone, whatsapp, ...social links }
 * }
 */

header('Content-Type: application/json; charset=utf-8');

try {
    $out = [
        'collections' => [],
        'settings'    => [],
    ];

    /* Map API collection key → DB table name + SELECT + row formatter */
    $map = [
        'videos' => [
            'table' => 'videos',
            'sql'   => 'SELECT slug, title, video_id, `desc`, status, sort_order
                        FROM videos WHERE status = "published"
                        ORDER BY sort_order, id',
            'fmt'   => fn(array $r) => [
                'slug'    => $r['slug'],
                'title'   => $r['title'],
                'videoId' => $r['video_id'],
                'desc'    => $r['desc'],
            ],
        ],
        'banners' => [
            'table' => 'banners',
            'sql'   => 'SELECT slug, title, label, img, link
                        FROM banners WHERE status = "published"
                        ORDER BY sort_order, id',
            'fmt'   => fn(array $r) => [
                'slug'  => $r['slug'],
                'title' => $r['title'],
                'label' => $r['label'] !== '' ? $r['label'] : $r['title'],
                'img'   => $r['img'],
                'link'  => $r['link'] !== '' ? $r['link'] : '#',
            ],
        ],
        'programs' => [
            'table' => 'programs',
            'sql'   => 'SELECT slug, title, img, `desc`
                        FROM programs WHERE status = "published"
                        ORDER BY sort_order, id',
            'fmt'   => fn(array $r) => [
                'slug'  => $r['slug'],
                'title' => $r['title'],
                'img'   => $r['img'],
                'desc'  => $r['desc'],
            ],
        ],
        'books' => [
            'table' => 'books',
            'sql'   => 'SELECT slug, title, subtitle, author, description,
                               key_lessons, cover, availability, buy_url,
                               sample_url, whatsapp_message
                        FROM books WHERE status = "published"
                        ORDER BY sort_order, id',
            'fmt'   => fn(array $r) => [
                'slug'            => $r['slug'],
                'title'           => $r['title'],
                'subtitle'        => $r['subtitle'],
                'author'          => $r['author'],
                'description'     => $r['description'],
                'keyLessons'      => json_decode($r['key_lessons'], true) ?: [],
                'cover'           => $r['cover'],
                'availability'    => $r['availability'],
                'buyUrl'          => $r['buy_url'],
                'sampleUrl'       => $r['sample_url'],
                'whatsappMessage' => $r['whatsapp_message'],
            ],
        ],
        'blog' => [
            'table' => 'blog_posts',
            'sql'   => 'SELECT slug, title, excerpt, `date`, read_time,
                               categories, cover, featured, author, html
                        FROM blog_posts WHERE status = "published"
                        ORDER BY sort_order, id DESC',
            'fmt'   => fn(array $r) => [
                'slug'       => $r['slug'],
                'title'      => $r['title'],
                'excerpt'    => $r['excerpt'],
                'date'       => $r['date'] ? date('Y-m-d', strtotime($r['date'])) : '',
                'readTime'   => $r['read_time'],
                'categories' => json_decode($r['categories'], true) ?: [],
                'cover'      => $r['cover'],
                'featured'   => (bool)$r['featured'],
                'author'     => $r['author'],
                'html'       => $r['html'],
            ],
        ],
        'stories' => [
            'table' => 'stories',
            'sql'   => 'SELECT slug, title, name, img, `desc`
                        FROM stories WHERE status = "published"
                        ORDER BY sort_order, id',
            'fmt'   => fn(array $r) => [
                'slug'  => $r['slug'],
                'title' => $r['title'],
                'name'  => $r['name'],
                'img'   => $r['img'],
                'desc'  => $r['desc'],
            ],
        ],
        'events' => [
            'table' => 'events',
            'sql'   => 'SELECT slug, title, event_date, location, img, `desc`
                        FROM events WHERE status = "published"
                        ORDER BY sort_order, id',
            'fmt'   => fn(array $r) => [
                'slug'     => $r['slug'],
                'title'    => $r['title'],
                'date'     => $r['event_date'] ? date('c', strtotime($r['event_date'])) : '',
                'location' => $r['location'],
                'img'      => $r['img'],
                'desc'     => $r['desc'],
            ],
        ],
        'resources' => [
            'table' => 'resources',
            'sql'   => 'SELECT slug, title, tag, img, `desc`
                        FROM resources WHERE status = "published"
                        ORDER BY sort_order, id',
            'fmt'   => fn(array $r) => [
                'slug'  => $r['slug'],
                'title' => $r['title'],
                'tag'   => $r['tag'],
                'img'   => $r['img'],
                'desc'  => $r['desc'],
            ],
        ],
        'principles' => [
            'table' => 'principles',
            'sql'   => 'SELECT slug, title, `desc`
                        FROM principles WHERE status = "published"
                        ORDER BY sort_order, id',
            'fmt'   => fn(array $r) => [
                'slug'  => $r['slug'],
                'title' => $r['title'],
                'desc'  => $r['desc'],
            ],
        ],
        'values' => [
            'table' => '`values`',
            'sql'   => 'SELECT slug, title, `desc`
                        FROM `values` WHERE status = "published"
                        ORDER BY sort_order, id',
            'fmt'   => fn(array $r) => [
                'slug'  => $r['slug'],
                'title' => $r['title'],
                'desc'  => $r['desc'],
            ],
        ],
        'audience' => [
            'table' => 'audience',
            'sql'   => 'SELECT slug, title, label, `desc`, link
                        FROM audience WHERE status = "published"
                        ORDER BY sort_order, id',
            'fmt'   => fn(array $r) => [
                'slug'  => $r['slug'],
                'title' => $r['title'],
                'label' => $r['label'],
                'desc'  => $r['desc'],
                'link'  => $r['link'],
            ],
        ],
        'media' => [
            'table' => 'media',
            'sql'   => 'SELECT slug, title, img, caption
                        FROM media WHERE status = "published"
                        ORDER BY sort_order, id',
            'fmt'   => fn(array $r) => [
                'slug'    => $r['slug'],
                'title'   => $r['title'],
                'img'     => $r['img'],
                'caption' => $r['caption'],
            ],
        ],
    ];

    foreach ($map as $key => $cfg) {
        $rows = db()->query($cfg['sql'])->fetchAll();
        $out['collections'][$key] = array_map($cfg['fmt'], $rows);
    }

    $out['settings'] = settings_all();

    json_out($out);

} catch (Throwable $e) {
    json_out(['error' => 'Server error', 'detail' => $e->getMessage()], 500);
}