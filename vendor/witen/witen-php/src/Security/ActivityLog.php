<?php

declare(strict_types=1);

namespace Witen\Security;

/** Pure bounded audit log and detection accounting; the caller owns atomic persistence. */
final class ActivityLog
{
    public const MAX_EVENTS = 500;

    public static function append(array &$state, string $category, string $ip, array $context, bool $minimized, bool $detection, ?int $now = null): void
    {
        $now ??= time();
        if ($now < 0 || !is_array($state['events'] ?? null)) {
            throw new \InvalidArgumentException('Invalid activity state.');
        }
        $totals = $state['activity_totals'] ?? ['recorded' => 0, 'started_at' => null];
        if (
            !is_array($totals) || !is_int($totals['recorded'] ?? null) || $totals['recorded'] < 0
            || ($detection && $totals['recorded'] === PHP_INT_MAX)
            || !(($totals['started_at'] ?? null) === null || (is_int($totals['started_at']) && $totals['started_at'] >= 0))
        ) {
            throw new \RuntimeException('Invalid activity counter.');
        }
        if ($detection) {
            $totals['recorded']++;
            $totals['started_at'] ??= $now;
        }
        if ($minimized && filter_var($ip, FILTER_VALIDATE_IP) !== false) {
            $ip = 'sha256:' . hash('sha256', (string) inet_pton($ip));
            if (isset($context['username']) && is_scalar($context['username'])) {
                $context['username'] = 'sha256:' . substr(hash('sha256', strtolower(trim((string) $context['username']))), 0, 16);
            }
        }
        $safe = [];
        foreach (['request_uri', 'request_method', 'username', 'label', 'reason', 'source'] as $key) {
            if (isset($context[$key]) && is_scalar($context[$key])) {
                $value = (string) $context[$key];
                if ($key === 'request_uri') {
                    $value = (string) (parse_url($value, PHP_URL_PATH) ?: '/');
                }
                $safe[$key] = substr($value, 0, 500);
            }
        }
        array_unshift($state['events'], array_merge(['timestamp' => $now, 'category' => substr($category, 0, 80), 'ip' => $ip], $safe));
        $state['events'] = array_slice($state['events'], 0, self::MAX_EVENTS);
        $state['activity_totals'] = $totals;
    }
}
