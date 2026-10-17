<?php

declare(strict_types=1);

namespace Witen\Security;

/** Independent observation window and ban expiry, owned by the caller's atomic state. */
final class LoginThrottle
{
    /**
     * A correct password still waiting for its second factor. Recorded for audit, it neither counts
     * as a failure nor clears the window: only a completed sign-in (`*_login_success`) does that, so
     * one valid password cannot reset the count between guesses. Wrong codes are `*_login_failed`.
     */
    public const FACTOR_PENDING = 'login_factor_pending';

    /**
     * Short one-way tag for the username a failure or success names, or null when none was given.
     * Usernames compare case-insensitively after trimming; only the tag is stored.
     */
    public static function accountTag(mixed $username): ?string
    {
        if (!is_scalar($username)) {
            return null;
        }
        $name = trim((string) $username);
        if ($name === '') {
            return null;
        }
        $name = substr($name, 0, 500);
        // mbstring is optional; without it only ASCII letters fold, which can only clear less.
        $name = function_exists('mb_strtolower') ? mb_strtolower($name, 'UTF-8') : strtolower($name);
        return substr(hash('sha256', 'witen-login:' . $name), 0, 16);
    }

    /**
     * Failure entries inside [$cutoff, $now], newest 50. An entry is a timestamp (no account) or
     * [timestamp, account tag]; anything else is dropped.
     *
     * @return list<int|array{0: int, 1: string}>
     */
    public static function window(mixed $entries, int $cutoff, int $now): array
    {
        if (!is_array($entries)) {
            return [];
        }
        $kept = [];
        foreach ($entries as $entry) {
            $timestamp = is_array($entry) ? ($entry[0] ?? null) : $entry;
            if (is_array($entry) && (count($entry) !== 2 || !is_string($entry[1] ?? null) || preg_match('/^[0-9a-f]{16}$/D', $entry[1]) !== 1)) {
                continue;
            }
            if (is_int($timestamp) && $timestamp >= $cutoff && $timestamp <= $now) {
                $kept[] = is_array($entry) ? [$timestamp, $entry[1]] : $timestamp;
            }
        }
        return array_slice($kept, -50);
    }

    /** A new failure entry for the window. */
    public static function failureEntry(int $now, ?string $tag): int|array
    {
        return $tag === null ? $now : [$now, $tag];
    }

    /**
     * Entries left after a successful sign-in: that account's own failures are cleared, failures
     * against other accounts stay. A success naming no account clears only untagged failures.
     *
     * @param list<int|array{0: int, 1: string}> $entries
     * @return list<int|array{0: int, 1: string}>
     */
    public static function afterSuccess(array $entries, ?string $tag): array
    {
        return array_values(array_filter(
            $entries,
            static fn (int|array $entry): bool => (is_array($entry) ? $entry[1] : null) !== $tag,
        ));
    }

    public static function isFailure(string $category): bool
    {
        return $category === 'login_failed' || str_ends_with($category, '_login_failed');
    }

    public static function isSuccess(string $category): bool
    {
        return $category === 'login_success' || str_ends_with($category, '_login_success');
    }

    public static function isFactorPending(string $category): bool
    {
        return $category === self::FACTOR_PENDING || str_ends_with($category, '_' . self::FACTOR_PENDING);
    }

    public static function isActive(array &$bans, string $key, ?int $now = null): bool
    {
        $now ??= time();
        if ($now < 1 || $key === '') {
            return false;
        }
        foreach ($bans as $identity => $expires) {
            if (!is_int($expires) || $expires <= $now) {
                unset($bans[$identity]);
            }
        }
        return isset($bans[$key]) && $bans[$key] > $now;
    }

    public static function record(array &$bans, string $key, string $category, int $failures, int $limit, int $duration, bool $enabled, int $now): void
    {
        if ($now < 1 || $limit < 3 || $limit > 50 || $duration < 60 || $duration > 86400) {
            throw new \InvalidArgumentException('Invalid login throttle configuration.');
        }
        foreach ($bans as $identity => $expires) {
            if (!is_int($expires) || $expires <= $now) {
                unset($bans[$identity]);
            }
        }
        if (self::isSuccess($category)) {
            // A success lifts the ban only when the failures left after clearing that account's own
            // are below the limit, so one valid account cannot lift a ban earned guessing another.
            if ($failures < $limit) {
                unset($bans[$key]);
            }
        } elseif (self::isFailure($category) && $enabled && $failures >= $limit && !isset($bans[$key]) && count($bans) < 4096) {
            // Do not extend an existing ban on each denied request or failure.
            $bans[$key] = $now + $duration;
        }
    }
}
