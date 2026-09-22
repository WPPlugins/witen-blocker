<?php

declare(strict_types=1);

namespace Witen\Security;

final class ThreatNetworkCatalog
{
    public const SCHEMA = 'witen.threat-networks/v1';
    private const MAX_NETWORKS = 10000, MAX_AGE = 172800;

    public function __construct(private readonly string $path)
    {
    }

    public function install(string $category, array $payload, ?int $now = null): int
    {
        if (
            !preg_match('/^[a-z][a-z0-9_-]{0,31}$/D', $category)
            || !is_array($payload['ips'] ?? null)
            || count($payload['ips']) > self::MAX_NETWORKS
        ) {
            throw new \InvalidArgumentException('Invalid threat catalog.');
        }
        $networks = [];
        foreach ($payload['ips'] as $network) {
            if (!is_string($network)) {
                throw new \InvalidArgumentException('Threat networks must be strings.');
            }
            $networks[NetworkAddress::normalize($network)] = true;
        }
        $installed = $now ?? time();
        $this->write([
            'schema_version' => self::SCHEMA,
            'category' => $category,
            'installed_at' => $installed,
            'expires_at' => $installed + self::MAX_AGE,
            'networks' => $networks,
        ]);
        return count($networks);
    }

    public function contains(string $category, string $ip, ?int $now = null): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }
        $snapshot = $this->snapshot();
        if (($snapshot['category'] ?? '') !== $category || (int) ($snapshot['expires_at'] ?? 0) < ($now ?? time())) {
            return false;
        }
        foreach (array_keys($snapshot['networks']) as $network) {
            if (NetworkAddress::contains((string) $network, $ip)) {
                return true;
            }
        }
        return false;
    }

    public function snapshot(): array
    {
        if (!is_file($this->path)) {
            return ['networks' => []];
        }
        try {
            $value = json_decode((string) file_get_contents($this->path), true, 16, JSON_THROW_ON_ERROR);
            return is_array($value)
                && ($value['schema_version'] ?? '') === self::SCHEMA
                && is_array($value['networks'] ?? null)
                && count($value['networks']) <= self::MAX_NETWORKS
                ? $value
                : ['networks' => []];
        } catch (\Throwable) {
            return ['networks' => []];
        }
    }

    private function write(array $value): void
    {
        $directory = dirname($this->path);
        if (!is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) {
            throw new \RuntimeException('Cannot create threat catalog directory.');
        }
        $tmp = tempnam($directory, '.witen-threats-');
        if ($tmp === false) {
            throw new \RuntimeException('Cannot create threat catalog.');
        }
        try {
            if (
                file_put_contents($tmp, json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), LOCK_EX) === false
                || !chmod($tmp, 0600)
                || !rename($tmp, $this->path)
            ) {
                throw new \RuntimeException('Cannot persist threat catalog.');
            }
        } finally {
            if (is_file($tmp)) {
                unlink($tmp);
            }
        }
    }
}
