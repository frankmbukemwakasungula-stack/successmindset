<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';

/**
 * GET stories.php              → { stories: [...], settings: {...} }
 * GET stories.php?slug=<slug>  → { story: {...},   settings: {...} } or 404
 */

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');

try {
    $slug = isset($_GET['slug']) ? trim((string)$_GET['slug']) : '';

    $cols = 'slug, title, name, img, `desc`, status, sort_order';

    if ($slug !== '') {
        $stmt = db()->prepare(
            "SELECT $cols FROM stories
             WHERE slug = ? AND status = 'published' LIMIT 1"
        );
        $stmt->execute([$slug]);
        $row = $stmt->fetch();

        if (!$row) {
            json_out(['error' => 'Story not found'], 404);
        }

        json_out([
            'story'    => stories_normalise($row),
            'settings' => settings_all(),
        ]);
    }

    $rows = db()->query(
        "SELECT $cols FROM stories
         WHERE status = 'published'
         ORDER BY sort_order, id"
    )->fetchAll();

    $stories = array_map('stories_normalise', $rows);

    json_out([
        'stories'  => $stories,
        'settings' => settings_all(),
    ]);

} catch (Throwable $e) {
    json_out(['error' => 'Server error', 'detail' => $e->getMessage()], 500);
}

function stories_normalise(array $r): array
{
    return [
        'slug'  => (string)$r['slug'],
        'title' => (string)$r['title'],
        'name'  => (string)$r['name'],
        'img'   => (string)$r['img'],
        'desc'  => (string)$r['desc'],
    ];
}