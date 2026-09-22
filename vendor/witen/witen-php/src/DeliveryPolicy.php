<?php

declare(strict_types=1);

namespace Witen;

use Witen\Transport\ResponseMetadata;
use Witen\Transport\TransportInterface;

/** Shared, non-blocking retry policy. State is persisted by the queue owner. */
final class DeliveryPolicy
{
    public static function ready(array $state, int $now): bool
    {
        return $now >= (int) ($state['next_attempt_at'] ?? 0);
    }

    public static function failure(TransportInterface $transport): array
    {
        $status = $transport instanceof ResponseMetadata ? $transport->getLastStatusCode() : null;
        if ($status !== null && ($status < 100 || $status > 599)) $status = null;
        $kind = match (true) {
            in_array($status, [401, 403], true) => 'authorization',
            in_array($status, [400, 413, 422], true) => 'invalid_record',
            $status === 429 => 'rate_limited',
            $status !== null && $status >= 400 && $status < 500 && $status !== 408 => 'configuration',
            default => 'unavailable',
        };
        return ['kind' => $kind, 'status' => $status,
            'retry_after' => $transport instanceof ResponseMetadata ? $transport->getRetryAfter() : null];
    }

    public static function failed(array $previous, array $failure, int $now, ?callable $random = null): array
    {
        $attempts = min(32, max(0, (int) ($previous['attempts'] ?? 0)) + 1);
        $kind = $failure['kind'] ?? 'unavailable';
        // Credentials may be rotated outside PHP. Recheck slowly, without
        // switching destinations or treating a rejected record as delivered.
        $cap = in_array($kind, ['authorization', 'configuration'], true) ? 3600 : min(900, 30 * (2 ** min(5, $attempts - 1)));
        $delay = ($random ?? 'random_int')((int) ceil($cap / 2), $cap);
        $after = self::retryAfter($failure['retry_after'] ?? null, $now);
        return ['attempts' => $attempts, 'next_attempt_at' => max($now + $delay, $after),
            'last_failure_at' => $now, 'kind' => $kind, 'status' => $failure['status'] ?? null];
    }

    private static function retryAfter(mixed $value, int $now): int
    {
        if (!is_string($value) || strlen($value) > 128) return 0;
        $value = trim($value);
        if (preg_match('/^[0-9]{1,10}$/D', $value)) {
            return $now + min(86400, (int) $value);
        }
        // Accept the HTTP-date format, not arbitrary strtotime expressions.
        $date = \DateTimeImmutable::createFromFormat('!D, d M Y H:i:s \G\M\T', $value, new \DateTimeZone('UTC'));
        if ($date === false || $date->format('D, d M Y H:i:s \G\M\T') !== $value) return 0;
        return min($now + 86400, max($now, $date->getTimestamp()));
    }

    public static function message(array $state): string
    {
        return match ($state['kind'] ?? '') {
            'authorization' => 'Delivery was rejected. Check the enrollment or Warden caller credential and permissions.',
            'configuration' => 'The reporting endpoint rejected this operation. Check the connection settings and versions.',
            'rate_limited' => 'Reporting is rate limited. Pending reports will be retried later.',
            'invalid_record' => 'A report was rejected. Check the quarantined records; valid reports continue separately.',
            'unavailable' => 'Reporting is temporarily unavailable. Pending reports remain queued.',
            default => '',
        };
    }
}
