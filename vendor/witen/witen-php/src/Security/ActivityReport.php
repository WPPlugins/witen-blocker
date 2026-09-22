<?php

declare(strict_types=1);

namespace Witen\Security;

/** Pure presentation of a bounded local audit log. */
final class ActivityReport
{
    public static function page(array $events, string $kind = 'events', string $query = '', int $page = 1, int $limit = 25): array
    {
        if (!in_array($kind, ['blocks', 'events', 'changes'], true) || $page < 1 || $limit < 1 || $limit > 100 || count($events) > 500) {
            throw new \InvalidArgumentException('Invalid activity page.');
        }
        $query = substr(trim($query), 0, 128);
        $rows = [];
        foreach ($events as $event) {
            $category = (string) ($event['category'] ?? '');
            $change = str_starts_with($category, 'policy_') || in_array($category, ['settings_updated', 'bot_policies_updated'], true);
            if (($kind === 'blocks' && $category !== 'http_blocked') || ($kind === 'events' && ($change || $category === 'http_blocked')) || ($kind === 'changes' && !$change)) {
                continue;
            }
            $haystack = '';
            foreach (['ip', 'category', 'reason', 'request_uri', 'request_method', 'username', 'source', 'label'] as $key) {
                if (is_scalar($event[$key] ?? null)) {
                    $haystack .= ' ' . $event[$key];
                }
            }
            if ($query === '' || stripos($haystack, $query) !== false) {
                $rows[] = $event;
            }
        }
        usort($rows, static fn (array $a, array $b): int => $b['timestamp'] <=> $a['timestamp']);
        $total = count($rows);
        $pages = max(1, (int) ceil($total / $limit));
        $page = min($page, $pages);
        return ['items' => array_slice($rows, ($page - 1) * $limit, $limit), 'total' => $total, 'pages' => $pages, 'page' => $page, 'query' => $query, 'kind' => $kind];
    }
}
