<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';

/**
 * GET blog.php               → { posts: [...], settings: {...} }
 * GET blog.php?slug=<slug>   → { post: {...},  settings: {...} } or 404
 */

header('Content-Type: application/json; charset=utf-8');

try {
    $slug = isset($_GET['slug']) ? trim((string)$_GET['slug']) : '';

    $cols = 'slug, title, excerpt, `date`, read_time, categories,
             cover, featured, author, html';

    if ($slug !== '') {
        $stmt = db()->prepare(
            "SELECT $cols FROM blog_posts
             WHERE slug = ? AND status = 'published' LIMIT 1"
        );
        $stmt->execute([$slug]);
        $row = $stmt->fetch();

        if (!$row) {
            json_out(['error' => 'Post not found'], 404);
        }

        json_out([
            'post'     => blog_normalise($row),
            'settings' => settings_all(),
        ]);
    }

    $rows = db()->query(
        "SELECT $cols FROM blog_posts
         WHERE status = 'published' ORDER BY sort_order, id DESC"
    )->fetchAll();

    $posts = array_map('blog_normalise', $rows);

    json_out([
        'posts'    => $posts,
        'settings' => settings_all(),
    ]);

} catch (Throwable $e) {
    json_out(['error' => 'Server error', 'detail' => $e->getMessage()], 500);
}

function blog_normalise(array $r): array
{
    $cats = json_decode($r['categories'] ?? '[]', true);
    if (!is_array($cats)) $cats = [];

    $date = (string)($r['date'] ?? '');
    if ($date !== '') {
        $ts = strtotime($date);
        if ($ts) $date = date('Y-m-d', $ts);
    }

    return [
        'slug'       => (string)$r['slug'],
        'title'      => (string)$r['title'],
        'excerpt'    => (string)$r['excerpt'],
        'date'       => $date,
        'readTime'   => (string)$r['read_time'],
        'categories' => $cats,
        'cover'      => (string)$r['cover'],
        'featured'   => (bool)$r['featured'],
        'author'     => (string)$r['author'],
        'html'       => (string)$r['html'],
    ];
}