<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';

/**
 * blog-social.php — reactions, comments, replies for blog posts
 *
 * GET  ?action=post_reactions&slug=<slug>
 *      → { reactions: { like: 12, love: 5 }, my: { like: true } }
 *
 * GET  ?action=comments&slug=<slug>
 *      → { items: [ { id, name, text, date, isAuthor, reactions, myReactions, replies: [...] } ] }
 *
 * POST ?action=react_post           { slug, type }
 *      → { ok, reactions, my }
 *
 * POST ?action=react_comment        { comment_id, type }
 *      → { ok, reactions, my }
 *
 * POST ?action=add_comment          { slug, name, email?, text, parent_id? }
 *      → { ok, comment: {...} }
 *
 * POST ?action=delete_comment       { id }
 *      → { ok }
 */

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');

ini_set('display_errors', '0');
ini_set('log_errors', '1');

/* ---------- Visitor ID (client sends X-Visitor-Id header) ---------- */
function visitor_id(): string
{
    $vid = $_SERVER['HTTP_X_VISITOR_ID'] ?? '';
    if ($vid && preg_match('/^[a-zA-Z0-9_\-]{8,64}$/', $vid)) return $vid;
    // Fallback: hash IP + UA — still identifies the same browser
    return 'ip_' . hash('sha256', ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0') . '|' . ($_SERVER['HTTP_USER_AGENT'] ?? ''));
}

/* ---------- Body parser ---------- */
function body(): array
{
    $raw = file_get_contents('php://input');
    $in  = $raw ? json_decode($raw, true) : [];
    return is_array($in) ? $in : ($_POST ?: []);
}

/* ---------- Reaction types ---------- */
const REACTION_TYPES = ['like', 'love', 'insightful', 'fire', 'clap', 'pray'];

/* ---------- Action dispatcher ---------- */
$action = (string)($_GET['action'] ?? '');

try {
    switch ($action) {

        /* ---------- READ: post reactions ---------- */
        case 'post_reactions': {
            $slug = trim((string)($_GET['slug'] ?? ''));
            if ($slug === '') json_out(['error' => 'slug required'], 400);

            $vid = visitor_id();
            $pdo = db();

            $stmt = $pdo->prepare(
                'SELECT reaction_type, COUNT(*) AS c
                 FROM blog_reactions WHERE post_slug = ?
                 GROUP BY reaction_type'
            );
            $stmt->execute([$slug]);
            $reactions = [];
            foreach (REACTION_TYPES as $t) $reactions[$t] = 0;
            foreach ($stmt->fetchAll() as $r) {
                $reactions[$r['reaction_type']] = (int)$r['c'];
            }

            $stmt = $pdo->prepare(
                'SELECT reaction_type FROM blog_reactions
                 WHERE post_slug = ? AND visitor_id = ?'
            );
            $stmt->execute([$slug, $vid]);
            $my = [];
            foreach (REACTION_TYPES as $t) $my[$t] = false;
            foreach ($stmt->fetchAll() as $r) {
                $my[$r['reaction_type']] = true;
            }

            json_out(['reactions' => $reactions, 'my' => $my]);
        }

        /* ---------- WRITE: toggle post reaction ---------- */
        case 'react_post': {
            if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') json_out(['error' => 'POST required'], 405);

            $in   = body();
            $slug = trim((string)($in['slug'] ?? ''));
            $type = (string)($in['type'] ?? '');

            if ($slug === '' || !in_array($type, REACTION_TYPES, true)) {
                json_out(['error' => 'slug and valid type required'], 400);
            }

            $vid = visitor_id();
            $pdo = db();

            $stmt = $pdo->prepare(
                'SELECT id FROM blog_reactions
                 WHERE post_slug = ? AND reaction_type = ? AND visitor_id = ? LIMIT 1'
            );
            $stmt->execute([$slug, $type, $vid]);
            $existing = $stmt->fetch();

            if ($existing) {
                $pdo->prepare('DELETE FROM blog_reactions WHERE id = ?')->execute([$existing['id']]);
            } else {
                $pdo->prepare(
                    'INSERT INTO blog_reactions (post_slug, reaction_type, visitor_id)
                     VALUES (?, ?, ?)'
                )->execute([$slug, $type, $vid]);
            }

            // Return fresh state
            $stmt = $pdo->prepare(
                'SELECT reaction_type, COUNT(*) AS c FROM blog_reactions
                 WHERE post_slug = ? GROUP BY reaction_type'
            );
            $stmt->execute([$slug]);
            $reactions = [];
            foreach (REACTION_TYPES as $t) $reactions[$t] = 0;
            foreach ($stmt->fetchAll() as $r) {
                $reactions[$r['reaction_type']] = (int)$r['c'];
            }

            $stmt = $pdo->prepare(
                'SELECT reaction_type FROM blog_reactions
                 WHERE post_slug = ? AND visitor_id = ?'
            );
            $stmt->execute([$slug, $vid]);
            $my = [];
            foreach (REACTION_TYPES as $t) $my[$t] = false;
            foreach ($stmt->fetchAll() as $r) {
                $my[$r['reaction_type']] = true;
            }

            json_out(['ok' => true, 'reactions' => $reactions, 'my' => $my]);
        }

        /* ---------- READ: comments + replies ---------- */
        case 'comments': {
            $slug = trim((string)($_GET['slug'] ?? ''));
            if ($slug === '') json_out(['error' => 'slug required'], 400);

            $vid = visitor_id();
            $pdo = db();

            $stmt = $pdo->prepare(
                'SELECT id, parent_id, name, text, is_author, created_at
                 FROM blog_comments
                 WHERE post_slug = ? AND status = ?
                 ORDER BY created_at ASC'
            );
            $stmt->execute([$slug, 'published']);
            $rows = $stmt->fetchAll();

            // Get all reactions for these comments
            $ids = array_map(fn($r) => (int)$r['id'], $rows);
            $reactionsByComment = [];
            $myByComment = [];
            if ($ids) {
                $marks = implode(',', array_fill(0, count($ids), '?'));

                $rs = $pdo->prepare(
                    "SELECT comment_id, reaction_type, COUNT(*) AS c
                     FROM blog_comment_reactions
                     WHERE comment_id IN ($marks)
                     GROUP BY comment_id, reaction_type"
                );
                $rs->execute($ids);
                foreach ($rs->fetchAll() as $r) {
                    $cid = (int)$r['comment_id'];
                    if (!isset($reactionsByComment[$cid])) $reactionsByComment[$cid] = [];
                    $reactionsByComment[$cid][$r['reaction_type']] = (int)$r['c'];
                }

                $rs = $pdo->prepare(
                    "SELECT comment_id, reaction_type
                     FROM blog_comment_reactions
                     WHERE comment_id IN ($marks) AND visitor_id = ?"
                );
                $rs->execute([...$ids, $vid]);
                foreach ($rs->fetchAll() as $r) {
                    $cid = (int)$r['comment_id'];
                    if (!isset($myByComment[$cid])) $myByComment[$cid] = [];
                    $myByComment[$cid][$r['reaction_type']] = true;
                }
            }

            // Build tree (top-level + nested replies)
            $items = [];
            foreach ($rows as $r) {
                $rid = (int)$r['id'];
                $items[$rid] = [
                    'id'          => $rid,
                    'parentId'    => $r['parent_id'] ? (int)$r['parent_id'] : null,
                    'name'        => (string)$r['name'],
                    'text'        => (string)$r['text'],
                    'isAuthor'    => (bool)$r['is_author'],
                    'date'        => $r['created_at'],
                    'reactions'   => $reactionsByComment[$rid] ?? [],
                    'myReactions' => $myByComment[$rid] ?? [],
                    'replies'     => [],
                ];
            }

            $topLevel = [];
            foreach ($items as $id => &$item) {
                if ($item['parentId'] && isset($items[$item['parentId']])) {
                    $items[$item['parentId']]['replies'][] = &$item;
                } else {
                    $topLevel[] = &$item;
                }
            }
            unset($item);

            json_out(['items' => $topLevel]);
        }

        /* ---------- WRITE: add comment or reply ---------- */
        case 'add_comment': {
            if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') json_out(['error' => 'POST required'], 405);

            $in      = body();
            $slug    = trim((string)($in['slug'] ?? ''));
            $name    = trim((string)($in['name'] ?? ''));
            $email   = trim((string)($in['email'] ?? ''));
            $text    = trim((string)($in['text'] ?? ''));
            $parent  = isset($in['parent_id']) && $in['parent_id'] ? (int)$in['parent_id'] : null;

            if ($slug === '' || $name === '' || $text === '') {
                json_out(['error' => 'slug, name, text required'], 400);
            }
            if (strlen($name) > 120)  json_out(['error' => 'Name too long'], 400);
            if (strlen($text) > 2000) json_out(['error' => 'Comment too long'], 400);

            $vid = visitor_id();
            $isAuthor = (strtolower($name) === 'wycliff makakala') ? 1 : 0;

            $pdo = db();
            $stmt = $pdo->prepare(
                'INSERT INTO blog_comments (post_slug, parent_id, name, email, text, is_author, visitor_id)
                 VALUES (?, ?, ?, ?, ?, ?, ?)'
            );
            $stmt->execute([$slug, $parent, $name, $email, $text, $isAuthor, $vid]);
            $id = (int)$pdo->lastInsertId();

            json_out([
                'ok' => true,
                'comment' => [
                    'id'          => $id,
                    'parentId'    => $parent,
                    'name'        => $name,
                    'text'        => $text,
                    'isAuthor'    => (bool)$isAuthor,
                    'date'        => date('c'),
                    'reactions'   => [],
                    'myReactions' => [],
                    'replies'     => [],
                ],
            ]);
        }

        /* ---------- WRITE: toggle comment reaction ---------- */
        case 'react_comment': {
            if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') json_out(['error' => 'POST required'], 405);

            $in   = body();
            $cid  = (int)($in['comment_id'] ?? 0);
            $type = (string)($in['type'] ?? '');

            if ($cid <= 0 || !in_array($type, REACTION_TYPES, true)) {
                json_out(['error' => 'comment_id and valid type required'], 400);
            }

            $vid = visitor_id();
            $pdo = db();

            // Confirm comment exists
            $check = $pdo->prepare('SELECT id FROM blog_comments WHERE id = ? AND status = ?');
            $check->execute([$cid, 'published']);
            if (!$check->fetch()) json_out(['error' => 'Comment not found'], 404);

            $stmt = $pdo->prepare(
                'SELECT id FROM blog_comment_reactions
                 WHERE comment_id = ? AND reaction_type = ? AND visitor_id = ? LIMIT 1'
            );
            $stmt->execute([$cid, $type, $vid]);
            $existing = $stmt->fetch();

            if ($existing) {
                $pdo->prepare('DELETE FROM blog_comment_reactions WHERE id = ?')->execute([$existing['id']]);
            } else {
                $pdo->prepare(
                    'INSERT INTO blog_comment_reactions (comment_id, reaction_type, visitor_id)
                     VALUES (?, ?, ?)'
                )->execute([$cid, $type, $vid]);
            }

            // Return fresh state
            $stmt = $pdo->prepare(
                'SELECT reaction_type, COUNT(*) AS c FROM blog_comment_reactions
                 WHERE comment_id = ? GROUP BY reaction_type'
            );
            $stmt->execute([$cid]);
            $reactions = [];
            foreach (REACTION_TYPES as $t) $reactions[$t] = 0;
            foreach ($stmt->fetchAll() as $r) {
                $reactions[$r['reaction_type']] = (int)$r['c'];
            }

            $stmt = $pdo->prepare(
                'SELECT reaction_type FROM blog_comment_reactions
                 WHERE comment_id = ? AND visitor_id = ?'
            );
            $stmt->execute([$cid, $vid]);
            $my = [];
            foreach (REACTION_TYPES as $t) $my[$t] = false;
            foreach ($stmt->fetchAll() as $r) {
                $my[$r['reaction_type']] = true;
            }

            json_out(['ok' => true, 'reactions' => $reactions, 'my' => $my]);
        }

        /* ---------- WRITE: delete comment ---------- */
        case 'delete_comment': {
            if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') json_out(['error' => 'POST required'], 405);

            $in = body();
            $id = (int)($in['id'] ?? 0);
            if ($id <= 0) json_out(['error' => 'Invalid id'], 400);

            // Soft delete
            db()->prepare('UPDATE blog_comments SET status = ? WHERE id = ?')
                ->execute(['deleted', $id]);

            json_out(['ok' => true]);
        }

        default:
            json_out(['error' => 'Unknown action'], 404);
    }

} catch (Throwable $e) {
    error_log('[blog-social] ' . $e->getMessage() . ' @ ' . $e->getFile() . ':' . $e->getLine());
    json_out(['error' => 'Server error', 'detail' => $e->getMessage()], 500);
}