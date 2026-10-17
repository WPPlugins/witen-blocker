<?php

declare(strict_types=1);

namespace Witen\Security;

use Witen\Cache\FileCache;
use Witen\Transport\TransportInterface;

/** A separate, expiring comment-protection list; never an authentication list. */
final class SpamBlocklist
{
    public const SCHEMA = 'witen.spam-blocklist/v1';
    public const KEY = 'comment-spam.snapshot';
    public const MAX_BYTES = 1048576;

    public function __construct(
        private readonly FileCache $cache,
        private readonly ?TransportInterface $transport = null,
        private readonly string $hmacKey = '',
    ) {
    }

    /** Background refresh only. Invalid responses leave the last good snapshot intact. */
    public function refresh(): int
    {
        $headers = $this->hmacKey !== '' ? ['X-Witen-HMAC-Key' => $this->hmacKey] : [];
        $body = $this->transport?->request('GET', '/api/v1/spam-blocklist', null, $headers);
        if (!is_string($body)) {
            throw new \RuntimeException('Spam list unavailable.');
        }
        $value = $this->decode($body);
        $count = $this->cache->withLock(self::KEY, function () use ($body, $value): int {
            $previous = $this->snapshot();
            if (($previous['generated_at'] ?? 0) > $value['generated_at']) {
                return count($previous['ips']);
            }
            if (!$this->cache->set(self::KEY, $body)) {
                throw new \RuntimeException('Cannot persist spam list.');
            }
            return $value['count'];
        });
        if (!is_int($count)) {
            throw new \RuntimeException('Spam list refresh is busy.');
        }
        return $count;
    }

    /**
     * Local reads only. Expired data never causes a new comment to be rejected.
     * @return array{status:string,ips:list<string>,count?:int,generated_at?:int}
     */
    public function snapshot(): array
    {
        $entry = $this->cache->snapshot(self::KEY, self::MAX_BYTES);
        if (!isset($entry['body']) || !is_string($entry['body'])) {
            return ['status' => 'unavailable', 'ips' => []];
        }
        try {
            $value = $this->decode($entry['body']);
        } catch (\RuntimeException | \JsonException $error) {
            return ['status' => 'unavailable', 'ips' => []];
        }
        return ['status' => 'current'] + $value;
    }

    public function contains(string $ip): bool
    {
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return false;
        }
        if (strlen($packed) === 16 && substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
            $packed = substr($packed, 12);
        }
        foreach ($this->snapshot()['ips'] as $candidate) {
            if (inet_pton($candidate) === $packed) {
                return true;
            }
        }
        return false;
    }

    /** @return array{schema:string,version:string,generated_at:int,expires_at:int,count:int,ips:list<string>,policy:array<string,int>} */
    private function decode(string $body): array
    {
        if (strlen($body) > self::MAX_BYTES) {
            throw new \RuntimeException('Spam list exceeds size limit.');
        }
        $value = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
        $now = time();
        if (!is_array($value) || ($value['schema'] ?? '') !== self::SCHEMA
            || !is_int($value['generated_at'] ?? null) || !is_int($value['expires_at'] ?? null)
            || $value['generated_at'] > $now + 60 || $value['generated_at'] <= 0
            || $value['expires_at'] <= $now || $value['expires_at'] <= $value['generated_at']
            || $value['expires_at'] - $value['generated_at'] > 3600
            || !is_int($value['count'] ?? null) || !is_array($value['ips'] ?? null)
            || !array_is_list($value['ips']) || $value['count'] !== count($value['ips'])
            || $value['count'] > 10000 || !is_array($value['policy'] ?? null)) {
            throw new \RuntimeException('Invalid spam list contract.');
        }
        foreach (['window_seconds' => 604800, 'min_reports' => 3, 'min_sensors' => 2, 'min_customers' => 2] as $key => $expected) {
            if (($value['policy'][$key] ?? null) !== $expected) {
                throw new \RuntimeException('Unsupported spam list policy.');
            }
        }
        $seen = [];
        foreach ($value['ips'] as $ip) {
            if (!is_string($ip) || filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false
                || inet_ntop(inet_pton($ip)) !== $ip || str_starts_with($ip, '::ffff:') || isset($seen[$ip])) {
                throw new \RuntimeException('Invalid spam list address.');
            }
            $seen[$ip] = true;
        }
        $ordered = $value['ips'];
        sort($ordered, SORT_STRING);
        if ($ordered !== $value['ips'] || !is_string($value['version'] ?? null)
            || !hash_equals(hash('sha256', implode("\n", $ordered)), $value['version'])) {
            throw new \RuntimeException('Spam list digest mismatch.');
        }
        return $value;
    }
}
