<?php

declare(strict_types=1);

namespace Witen\Security;

final class DnsResolver
{
    public function __construct(
        private readonly string $cachePath,
        private readonly mixed $reverseLookup = null,
        private readonly mixed $forwardLookup = null
    ) {
    }

    public function resolve(string $ip, ?int $now = null): array
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return ['hostname' => '', 'addresses' => []];
        }
        $now ??= time();
        $cache = $this->read();
        if (isset($cache[$ip]) && (int) ($cache[$ip]['expires_at'] ?? 0) > $now) {
            return ['hostname' => (string) $cache[$ip]['hostname'], 'addresses' => (array) $cache[$ip]['addresses']];
        }
        $hostname = $this->reverse($ip);
        $addresses = $hostname !== '' ? $this->forward($hostname) : [];
        $result = [
            'hostname' => $hostname,
            'addresses' => array_values(array_unique(array_filter(
                $addresses,
                static fn ($value): bool => is_string($value) && filter_var($value, FILTER_VALIDATE_IP) !== false
            ))),
        ];
        $cache[$ip] = $result + ['expires_at' => $now + ($result['addresses'] === [] ? 300 : 86400)];
        if (count($cache) > 500) {
            uasort($cache, static fn(array $a, array $b): int => (int) ($b['expires_at'] ?? 0) <=> (int) ($a['expires_at'] ?? 0));
            $cache = array_slice($cache, 0, 500, true);
        }
        $this->write($cache);
        return $result;
    }

    private function reverse(string $ip): string
    {
        try {
            $host = is_callable($this->reverseLookup) ? ($this->reverseLookup)($ip) : gethostbyaddr($ip);
        } catch (\Throwable) {
            return '';
        }
        if (!is_string($host) || $host === '' || $host === $ip || strlen($host) > 253) {
            return '';
        }
        $host = strtolower(rtrim($host, '.'));
        return preg_match('/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/D', $host) ? $host : '';
    }

    private function forward(string $host): array
    {
        try {
            if (is_callable($this->forwardLookup)) {
                $result = ($this->forwardLookup)($host);
                return is_array($result) ? $result : [];
            }
            $addresses = gethostbynamel($host) ?: [];
            if (function_exists('dns_get_record')) {
                foreach (dns_get_record($host, DNS_AAAA) ?: [] as $record) {
                    if (is_string($record['ipv6'] ?? null)) {
                        $addresses[] = $record['ipv6'];
                    }
                }
            }
            return $addresses;
        } catch (\Throwable) {
            return [];
        }
    }

    private function read(): array
    {
        if (!is_file($this->cachePath)) {
            return [];
        }
        try {
            $value = json_decode((string) file_get_contents($this->cachePath), true, 16, JSON_THROW_ON_ERROR);
            return is_array($value) ? $value : [];
        } catch (\Throwable) {
            return [];
        }
    }

    private function write(array $value): void
    {
        $directory = dirname($this->cachePath);
        if (!is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) {
            throw new \RuntimeException('Cannot create DNS cache directory.');
        }
        $temporary = tempnam($directory, '.witen-dns-');
        if ($temporary === false) {
            throw new \RuntimeException('Cannot create DNS cache.');
        }
        try {
            if (
                file_put_contents($temporary, json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), LOCK_EX) === false
                || !chmod($temporary, 0600)
                || !rename($temporary, $this->cachePath)
            ) {
                throw new \RuntimeException('Cannot persist DNS cache.');
            }
        } finally {
            if (is_file($temporary)) {
                unlink($temporary);
            }
        }
    }
}
