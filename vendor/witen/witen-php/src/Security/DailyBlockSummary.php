<?php

declare(strict_types=1);

namespace Witen\Security;

/** Bounded, local request counters. Call once after a final blocking decision. */
final class DailyBlockSummary
{
    public const DAYS = 30;
    public const MAX_SCOPES = 128;
    private const MAX_BYTES = 2097152;
    public const CATEGORIES = [
        'local_block', 'login_rate_limited', 'tor_exit', 'named_bot',
        'missing_user_agent', 'invalid_client_ip', 'network_blocklist',
        'bot_attack_tool', 'bot_automation', 'bot_ai_crawler', 'bot_search_crawler',
        'bot_seo_tool', 'bot_social', 'bot_monitoring', 'bot_crawler', 'other',
    ];

    /** The caller supplies an existing private directory, never a visitor-controlled path. */
    public function __construct(private readonly string $path)
    {
    }

    public function record(string $scope, string $category, ?int $now = null): void
    {
        self::validateScope($scope);
        $now ??= time();
        $day = gmdate('Y-m-d', $now);
        $cutoff = gmdate('Y-m-d', $now - (self::DAYS - 1) * 86400);
        $category = in_array($category, self::CATEGORIES, true) ? $category : 'other';
        $this->locked(function () use ($scope, $category, $now, $day, $cutoff): void {
            $state = $this->read();
            $state['days'] = array_filter($state['days'], static fn ($key) => $key >= $cutoff && $key <= $day, ARRAY_FILTER_USE_KEY);
            $scopes = [];
            foreach ($state['days'] as $entries) {
                $scopes += $entries;
            }
            if (!isset($scopes[$scope]) && count($scopes) >= self::MAX_SCOPES) {
                throw new \RuntimeException('Summary scope capacity reached.');
            }
            $count = $state['days'][$day][$scope][$category] ?? 0;
            if ($count >= PHP_INT_MAX) {
                throw new \RuntimeException('Summary counter capacity reached.');
            }
            $state['days'][$day][$scope][$category] = $count + 1;
            $state['started_at'] ??= $now;
            $this->write($state);
        });
    }

    /** Run from scheduled maintenance so old counters expire even without new blocks. */
    public function prune(?int $now = null): void
    {
        $now ??= time();
        $cutoff = gmdate('Y-m-d', $now - (self::DAYS - 1) * 86400);
        $day = gmdate('Y-m-d', $now);
        $this->locked(function () use ($cutoff, $day): void {
            $state = $this->read();
            $days = array_filter($state['days'], static fn ($key) => $key >= $cutoff && $key <= $day, ARRAY_FILTER_USE_KEY);
            if ($days !== $state['days']) {
                $state['days'] = $days;
                $this->write($state);
            }
        });
    }

    private function locked(callable $callback): void
    {
        if (is_link($this->path) || is_link($this->path . '.lock')) {
            throw new \RuntimeException('Refusing symlinked summary storage.');
        }
        $lock = @fopen($this->path . '.lock', 'c');
        if ($lock === false) {
            throw new \RuntimeException('Cannot open summary lock.');
        }
        try {
            if (!chmod($this->path . '.lock', 0600) || !flock($lock, LOCK_EX)) {
                throw new \RuntimeException('Cannot lock summary storage.');
            }
            $callback();
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** Zeroes mean no recorded blocks, not proof that traffic reached this integration. */
    public function report(string $scope, string $start, string $end, ?int $now = null): array
    {
        self::validateScope($scope);
        $now ??= time();
        $first = self::date($start);
        $last = self::date($end);
        $cutoff = gmdate('Y-m-d', $now - (self::DAYS - 1) * 86400);
        if ($start < $cutoff || $end > gmdate('Y-m-d', $now) || $first > $last) {
            throw new \InvalidArgumentException('Choose dates within the last 30 UTC days.');
        }
        $state = $this->read();
        $days = $reasons = $scopes = [];
        foreach ($state['days'] as $day => $entries) {
            if ($day >= $cutoff && $day <= gmdate('Y-m-d', $now)) {
                $scopes += $entries;
            }
        }
        for ($timestamp = $first; $timestamp <= $last; $timestamp += 86400) {
            $day = gmdate('Y-m-d', $timestamp);
            $entries = $state['days'][$day][$scope] ?? [];
            $days[$day] = array_sum($entries);
            foreach ($entries as $category => $count) {
                $reasons[$category] = ($reasons[$category] ?? 0) + $count;
            }
        }
        arsort($reasons);
        return [
            'schema_version' => 'witen.block-summary-report/v1',
            'scope' => $scope, 'start' => $start, 'end' => $end, 'timezone' => 'UTC',
            'started_at' => $state['started_at'], 'total' => array_sum($days),
            'days' => $days, 'reasons' => $reasons,
            'at_capacity' => count($scopes) >= self::MAX_SCOPES,
        ];
    }

    private static function validateScope(string $scope): void
    {
        if (!preg_match('/^[a-z][a-z0-9_-]{0,31}(?::[1-9][0-9]{0,9})?$/D', $scope)) {
            throw new \InvalidArgumentException('Invalid summary scope.');
        }
    }

    private static function date(string $date): int
    {
        $parsed = \DateTimeImmutable::createFromFormat('!Y-m-d', $date, new \DateTimeZone('UTC'));
        if ($parsed === false || $parsed->format('Y-m-d') !== $date) {
            throw new \InvalidArgumentException('Use a valid YYYY-MM-DD date.');
        }
        return $parsed->getTimestamp();
    }

    private function read(): array
    {
        if (is_link($this->path)) {
            throw new \RuntimeException('Refusing symlinked summary storage.');
        }
        if (!file_exists($this->path)) {
            return ['schema_version' => 'witen.block-summary/v1', 'started_at' => null, 'days' => []];
        }
        $handle = @fopen($this->path, 'rb');
        if ($handle === false) {
            throw new \RuntimeException('Cannot read summary storage.');
        }
        try {
            $json = stream_get_contents($handle, self::MAX_BYTES + 1);
        } finally {
            fclose($handle);
        }
        if ($json === false || strlen($json) > self::MAX_BYTES) {
            throw new \RuntimeException('Summary storage exceeds its size limit.');
        }
        $state = json_decode($json, true, 16, JSON_THROW_ON_ERROR);
        if (
            !is_array($state) || ($state['schema_version'] ?? null) !== 'witen.block-summary/v1'
            || !is_int($state['started_at'] ?? null) || $state['started_at'] < 0
            || !is_array($state['days'] ?? null) || count($state['days']) > self::DAYS
            || array_diff(array_keys($state), ['schema_version', 'started_at', 'days']) !== []
        ) {
            throw new \RuntimeException('Invalid summary schema.');
        }
        $scopes = [];
        foreach ($state['days'] as $day => $entries) {
            try {
                self::date((string) $day);
            } catch (\InvalidArgumentException $exception) {
                throw new \RuntimeException('Invalid stored summary date.', 0, $exception);
            }
            if (!is_array($entries)) {
                throw new \RuntimeException('Invalid summary entries.');
            }
            $scopes += $entries;
            foreach ($entries as $scope => $reasons) {
                try {
                    self::validateScope((string) $scope);
                } catch (\InvalidArgumentException $exception) {
                    throw new \RuntimeException('Invalid stored summary scope.', 0, $exception);
                }
                if (!is_array($reasons) || count($reasons) > count(self::CATEGORIES)) {
                    throw new \RuntimeException('Invalid summary reasons.');
                }
                foreach ($reasons as $category => $count) {
                    if (!in_array($category, self::CATEGORIES, true) || !is_int($count) || $count < 1) {
                        throw new \RuntimeException('Invalid summary counter.');
                    }
                }
            }
        }
        if (count($scopes) > self::MAX_SCOPES) {
            throw new \RuntimeException('Too many summary scopes.');
        }
        return $state;
    }

    private function write(array $state): void
    {
        $json = json_encode($state, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        if (strlen($json) > self::MAX_BYTES) {
            throw new \RuntimeException('Summary storage exceeds its size limit.');
        }
        $temporary = tempnam(dirname($this->path), '.witen-summary-');
        if ($temporary === false) {
            throw new \RuntimeException('Cannot stage summary.');
        }
        try {
            if (
                !chmod($temporary, 0600) || file_put_contents($temporary, $json) !== strlen($json)
                || !rename($temporary, $this->path)
            ) {
                throw new \RuntimeException('Cannot persist summary.');
            }
        } finally {
            if (is_file($temporary)) {
                unlink($temporary);
            }
        }
    }
}
