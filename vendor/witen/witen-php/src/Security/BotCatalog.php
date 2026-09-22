<?php

declare(strict_types=1);

namespace Witen\Security;

final class BotCatalog
{
    public const SCHEMA = 'witen.bot-data/v1';

    public function __construct(private readonly string $path)
    {
    }

    public function install(array $payload, ?int $now = null): int
    {
        if (
            ($payload['schema_version'] ?? '') !== self::SCHEMA
            || !is_string($payload['dataset_version'] ?? null)
            || !preg_match('/^[a-f0-9]{64}$/D', $payload['dataset_version'])
        ) {
            throw new \InvalidArgumentException('Bot catalog metadata is invalid.');
        }
        $bots = [];
        foreach (['crawlers' => 'crawler', 'monitoring' => 'monitoring'] as $group => $fallback) {
            if (!is_array($payload[$group] ?? null)) {
                throw new \InvalidArgumentException('Bot catalog groups are invalid.');
            }
            foreach ($payload[$group] as $key => $service) {
                if (
                    count($bots) >= 1000
                    || !is_string($key)
                    || !preg_match('/^[a-z0-9][a-z0-9 ._()-]{0,127}$/iD', $key)
                    || !is_array($service)
                ) {
                    throw new \InvalidArgumentException('Bot catalog service is invalid.');
                }
                $bots[$key] = $this->service($key, $service, $fallback);
            }
        }
        if ($bots === []) {
            throw new \InvalidArgumentException('Bot catalog cannot be empty.');
        }
        $this->write([
            'schema_version' => self::SCHEMA,
            'dataset_version' => $payload['dataset_version'],
            'generated_at' => max(0, (int) ($payload['generated_at'] ?? 0)),
            'installed_at' => $now ?? time(),
            'bots' => $bots,
        ]);
        return count($bots);
    }

    public function snapshot(): array
    {
        if (!is_file($this->path)) {
            return ['bots' => []];
        }
        try {
            $value = json_decode((string) file_get_contents($this->path), true, 64, JSON_THROW_ON_ERROR);
            return is_array($value) && is_array($value['bots'] ?? null) ? $value : ['bots' => []];
        } catch (\Throwable) {
            return ['bots' => []];
        }
    }

    private function service(string $key, array $service, string $fallback): array
    {
        $category = (string) ($service['category'] ?? $fallback);
        if (!in_array($category, ['crawler', 'monitoring', 'search_engine', 'ai_crawler', 'seo_tool', 'social'], true)) {
            throw new \InvalidArgumentException('Bot category is invalid.');
        }
        $lists = [];
        foreach (['ipv4', 'ipv6', 'user_agent_patterns', 'rdns_patterns'] as $field) {
            if (!is_array($service[$field] ?? null) || count($service[$field]) > 100000) {
                throw new \InvalidArgumentException('Bot identity list is invalid.');
            }
            $lists[$field] = [];
            foreach ($service[$field] as $value) {
                if (!is_string($value) || $value === '' || strlen($value) > 512 || preg_match('/[\x00-\x1f\x7f]/', $value)) {
                    throw new \InvalidArgumentException('Bot identity is invalid.');
                }
                $lists[$field][] = in_array($field, ['ipv4', 'ipv6'], true) ? NetworkAddress::normalize($value) : strtolower($value);
            }
        }
        return [
            'key' => $key,
            'name' => substr((string) ($service['name'] ?? $key), 0, 128),
            'description' => substr((string) ($service['description'] ?? ''), 0, 1000),
            'website' => substr((string) ($service['website'] ?? ''), 0, 1000),
            'category' => $category,
            'default_allowed' => !empty($service['default_allowed']),
            'default_blocked' => !empty($service['default_blocked']),
            'authoritative' => !empty($service['ip_list_authoritative']),
            'ipv4' => $lists['ipv4'],
            'ipv6' => $lists['ipv6'],
            'ua_patterns' => $lists['user_agent_patterns'],
            'rdns_patterns' => $lists['rdns_patterns'],
        ];
    }

    private function write(array $catalog): void
    {
        $directory = dirname($this->path);
        if (!is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) {
            throw new \RuntimeException('Cannot create bot catalog directory.');
        }
        $temporary = tempnam($directory, '.witen-bots-');
        if ($temporary === false) {
            throw new \RuntimeException('Cannot create bot catalog.');
        }
        try {
            if (
                file_put_contents($temporary, json_encode($catalog, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), LOCK_EX) === false
                || !chmod($temporary, 0600)
                || !rename($temporary, $this->path)
            ) {
                throw new \RuntimeException('Cannot persist bot catalog.');
            }
        } finally {
            if (is_file($temporary)) {
                unlink($temporary);
            }
        }
    }
}
