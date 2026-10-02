<?php

declare(strict_types=1);

namespace Witen\Security;

/** Independent observation window and ban expiry, owned by the caller's atomic state. */
final class LoginThrottle
{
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
        if ($category === 'login_success' || str_ends_with($category, '_login_success')) {
            unset($bans[$key]);
        } elseif (($category === 'login_failed' || str_ends_with($category, '_login_failed')) && $enabled && $failures >= $limit && !isset($bans[$key]) && count($bans) < 4096) {
            // Do not extend an existing ban on each denied request or failure.
            $bans[$key] = $now + $duration;
        }
    }
}
