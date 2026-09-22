<?php

declare(strict_types=1);

namespace Witen\Security;

use Witen\Cache\FileCache;
use Witen\Transport\TransportInterface;

final class BlocklistProfile
{
    public const PROFILES = ['wordpress', 'ssh', 'global', 'correlated'];
    public const STRICTNESS = ['conservative', 'balanced', 'broad', 'aggressive'];

    public function __construct(private readonly FileCache $cache, private readonly ?TransportInterface $transport = null)
    {
    }

    public static function key(string $profile, string $strictness): string
    {
        if (!in_array($profile, self::PROFILES, true) || !in_array($strictness, self::STRICTNESS, true)) {
            throw new \InvalidArgumentException('Invalid blocklist profile or strictness.');
        }
        return 'profile.' . $profile . '.' . $strictness;
    }

    public function refresh(string $profile, string $strictness): int
    {
        $key = self::key($profile, $strictness);
        $body = $this->transport?->request('GET', '/api/v1/blocklist-profiles/' . $profile . '?limit=10000&strictness=' . $strictness);
        if (!is_string($body)) {
            throw new \RuntimeException('Blocklist profile unavailable.');
        }
        $networks = $this->decode($body, $profile, $strictness);
        if (!$this->cache->set($key, $body)) {
            throw new \RuntimeException('Cannot persist blocklist profile.');
        }
        return count($networks);
    }

    public function snapshot(string $profile, string $strictness): array
    {
        $snapshot = $this->cache->snapshot(self::key($profile, $strictness));
        try {
            $snapshot['networks'] = isset($snapshot['body']) ? $this->decode($snapshot['body'], $profile, $strictness) : [];
        } catch (\Throwable) {
            return ['status' => 'unavailable', 'networks' => []];
        }
        unset($snapshot['body']);
        return $snapshot;
    }

    private function decode(string $body, string $profile, string $strictness): array
    {
        if (strlen($body) > 8388608) {
            throw new \RuntimeException('Profile response exceeds limits.');
        }
        $value = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
        $ips = $value['ips'] ?? (($value['count'] ?? null) === 0 ? [] : null);
        if (
            ($value['schema'] ?? '') !== 'witen.blocklist-profile/v1' || ($value['profile']['id'] ?? '') !== $profile
            || ($value['strictness']['id'] ?? '') !== $strictness || !is_array($ips) || !array_is_list($ips)
            || count($ips) > 10000 || ($value['count'] ?? null) !== count($ips)
        ) {
            throw new \RuntimeException('Invalid profile response schema.');
        }
        $networks = [];
        foreach ($ips as $ip) {
            if (!is_string($ip)) {
                throw new \RuntimeException('Invalid profile entry.');
            }
            $networks[NetworkAddress::normalize($ip)] = true;
        }
        return array_keys($networks);
    }
}
