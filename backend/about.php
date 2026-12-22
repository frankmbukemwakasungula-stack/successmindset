<?php
declare(strict_types=1);
require_once __DIR__ . '/config.php';

/**
 * GET about.php
 *
 * Returns everything the About page needs:
 * {
 *   collections: {
 *     values, audience,
 *     timeline, achievements, expertise
 *   },
 *   settings: {
 *     aboutIntro,
 *     founderName, founderRole, founderPhoto,
 *     founderLead, founderBio1, founderBio2, founderBio3,
 *     founderLocation, founderFocus, founderWorksWith, founderSpeaks,
 *     founderSignature, founderSigRole,
 *     founderQuote, founderQuoteAttribution,
 *     mission, vision,
 *     stat1Value, stat1Label, stat2Value, stat2Label,
 *     stat3Value, stat3Label, stat4Value, stat4Label,
 *     tagline, logo, ...socials
 *   }
 * }
 */

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: public, max-age=60');

try {
    $out = [
        'collections' => [],
        'settings'    => [],
    ];

    /* ---------- values ---------- */
    try {
        $out['collections']['values'] = array_map(
            static fn(array $r): array => [
                'slug'  => (string)($r['slug']  ?? ''),
                'title' => (string)($r['title'] ?? ''),
                'desc'  => (string)($r['desc']  ?? ''),
                'icon'  => (string)($r['icon']  ?? 'fa-award'),
            ],
            db()->query(
                "SELECT slug, title, `desc`, icon FROM `values`
                 WHERE status = 'published' AND deleted_at IS NULL
                 ORDER BY sort_order, id"
            )->fetchAll(PDO::FETCH_ASSOC)
        );
    } catch (Throwable $e) {
        error_log('[about] values: ' . $e->getMessage());
        $out['collections']['values'] = [];
    }

    /* ---------- audience ---------- */
    try {
        $out['collections']['audience'] = array_map(
            static fn(array $r): array => [
                'slug'  => (string)($r['slug']  ?? ''),
                'title' => (string)($r['title'] ?? ''),
                'label' => (string)($r['label'] ?? ''),
                'desc'  => (string)($r['desc']  ?? ''),
                'link'  => (string)($r['link']  ?? ''),
            ],
            db()->query(
                "SELECT slug, title, label, `desc`, link FROM `audience`
                 WHERE status = 'published' AND deleted_at IS NULL
                 ORDER BY sort_order, id"
            )->fetchAll(PDO::FETCH_ASSOC)
        );
    } catch (Throwable $e) {
        error_log('[about] audience: ' . $e->getMessage());
        $out['collections']['audience'] = [];
    }

    /* ---------- timeline ---------- */
    try {
        $out['collections']['timeline'] = array_map(
            static fn(array $r): array => [
                'phase'       => (string)($r['phase']       ?? ''),
                'title'       => (string)($r['title']       ?? ''),
                'role'        => (string)($r['role']        ?? ''),
                'description' => (string)($r['description'] ?? ''),
            ],
            db()->query(
                "SELECT phase, title, role, description FROM founder_timeline
                 WHERE status = 'published'
                 ORDER BY sort_order, id"
            )->fetchAll(PDO::FETCH_ASSOC)
        );
    } catch (Throwable $e) {
        error_log('[about] timeline: ' . $e->getMessage());
        $out['collections']['timeline'] = [];
    }

    /* ---------- achievements ---------- */
    try {
        $out['collections']['achievements'] = array_map(
            static function (array $r): array {
                $tags = (string)($r['meta_tags'] ?? '');
                $metaTags = $tags !== ''
                    ? array_values(array_filter(
                        array_map('trim', explode(',', $tags)),
                        static fn(string $v): bool => $v !== ''
                    ))
                    : [];
                return [
                    'title'       => (string)($r['title']       ?? ''),
                    'description' => (string)($r['description'] ?? ''),
                    'icon'        => (string)($r['icon']        ?? ''),
                    'metaTags'    => $metaTags,
                ];
            },
            db()->query(
                "SELECT title, description, icon, meta_tags FROM founder_achievements
                 WHERE status = 'published'
                 ORDER BY sort_order, id"
            )->fetchAll(PDO::FETCH_ASSOC)
        );
    } catch (Throwable $e) {
        error_log('[about] achievements: ' . $e->getMessage());
        $out['collections']['achievements'] = [];
    }

    /* ---------- expertise ---------- */
    try {
        $out['collections']['expertise'] = array_map(
            static fn(array $r): array => [
                'title'       => (string)($r['title']       ?? ''),
                'description' => (string)($r['description'] ?? ''),
                'icon'        => (string)($r['icon']        ?? ''),
            ],
            db()->query(
                "SELECT title, description, icon FROM founder_expertise
                 WHERE status = 'published'
                 ORDER BY sort_order, id"
            )->fetchAll(PDO::FETCH_ASSOC)
        );
    } catch (Throwable $e) {
        error_log('[about] expertise: ' . $e->getMessage());
        $out['collections']['expertise'] = [];
    }

    /* ---------- settings ---------- */
    $settings = settings_all();
    $out['settings'] = is_array($settings) ? $settings : [];

    json_out($out);

} catch (Throwable $e) {
    error_log('[about] fatal: ' . $e->getMessage());
    json_out(['error' => 'Server error'], 500);
}