<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';

/**
 * GET books.php              → { books: [...], settings: {...} }
 * GET books.php?slug=<slug>  → { book: {...},  settings: {...} } or 404
 */

header('Content-Type: application/json; charset=utf-8');

try {
    $slug = isset($_GET['slug']) ? trim((string)$_GET['slug']) : '';

    $cols = 'slug, title, subtitle, author, description, key_lessons,
             cover, availability, buy_url, sample_url, whatsapp_message';

    if ($slug !== '') {
        $stmt = db()->prepare(
            "SELECT $cols FROM books
             WHERE slug = ? AND status = 'published' LIMIT 1"
        );
        $stmt->execute([$slug]);
        $row = $stmt->fetch();

        if (!$row) {
            json_out(['error' => 'Book not found'], 404);
        }

        json_out([
            'book'     => books_normalise($row),
            'settings' => settings_all(),
        ]);
    }

    $rows = db()->query(
        "SELECT $cols FROM books
         WHERE status = 'published' ORDER BY sort_order, id"
    )->fetchAll();

    $books = array_map('books_normalise', $rows);

    json_out([
        'books'    => $books,
        'settings' => settings_all(),
    ]);

} catch (Throwable $e) {
    json_out(['error' => 'Server error', 'detail' => $e->getMessage()], 500);
}

function books_normalise(array $r): array
{
    $lessons = json_decode($r['key_lessons'] ?? '[]', true);
    if (!is_array($lessons)) $lessons = [];

    return [
        'slug'            => (string)$r['slug'],
        'title'           => (string)$r['title'],
        'subtitle'        => (string)$r['subtitle'],
        'author'          => (string)$r['author'],
        'description'     => (string)$r['description'],
        'keyLessons'      => $lessons,
        'cover'           => (string)$r['cover'],
        'availability'    => (string)$r['availability'],
        'buyUrl'          => (string)$r['buy_url'],
        'sampleUrl'       => (string)$r['sample_url'],
        'whatsappMessage' => (string)$r['whatsapp_message'],
    ];
}