<?php

declare(strict_types=1);

namespace Witen\Security;

final class MaintenanceScheduler
{
    public function __construct(private readonly string $statePath)
    {
    }

    public function run(array $jobs, ?int $now = null): array
    {
        if (count($jobs) > 20) {
            throw new \InvalidArgumentException('Too many jobs.');
        }
        foreach ($jobs as $name => $job) {
            if (
                !is_string($name)
                || !preg_match('/^[a-z][a-z0-9_]{0,63}$/D', $name)
                || !is_int($job['interval'] ?? null)
                || $job['interval'] < 60
                || !is_callable($job['callback'] ?? null)
            ) {
                throw new \InvalidArgumentException('Invalid job definition.');
            }
        }
        $now ??= time();
        $directory = dirname($this->statePath);
        if (!is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) {
            throw new \RuntimeException('Cannot create maintenance directory.');
        }
        $lock = fopen($this->statePath . '.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
            return ['locked' => true, 'jobs' => []];
        }
        try {
            $state = $this->read();
            $results = [];
            foreach ($jobs as $name => $job) {
                $last = (int) ($state['jobs'][$name]['last_started'] ?? 0);
                if ($last > 0 && $now - $last < $job['interval']) {
                    continue;
                }
                $state['jobs'][$name] = ['last_started' => $now, 'status' => 'running'];
                $this->write($state);
                try {
                    $detail = $job['callback']();
                    $state['jobs'][$name] = [
                        'last_started' => $now,
                        'last_completed' => time(),
                        'status' => 'success',
                        'detail' => $this->detail($detail),
                    ];
                    $results[$name] = 'success';
                } catch (\Throwable $exception) {
                    $state['jobs'][$name] = [
                        'last_started' => $now,
                        'last_completed' => time(),
                        'status' => 'failed',
                        'detail' => substr($exception->getMessage(), 0, 500),
                    ];
                    $results[$name] = 'failed';
                }
                $this->write($state);
            }
            return ['locked' => false, 'jobs' => $results];
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    public function snapshot(): array
    {
        return $this->read();
    }

    private function read(): array
    {
        if (!is_file($this->statePath)) {
            return ['schema_version' => 'witen.maintenance/v1', 'jobs' => []];
        }
        try {
            $state = json_decode((string) file_get_contents($this->statePath), true, 16, JSON_THROW_ON_ERROR);
            return is_array($state) && is_array($state['jobs'] ?? null)
                ? $state
                : ['schema_version' => 'witen.maintenance/v1', 'jobs' => []];
        } catch (\Throwable) {
            return ['schema_version' => 'witen.maintenance/v1', 'jobs' => []];
        }
    }

    private function write(array $state): void
    {
        $state['schema_version'] = 'witen.maintenance/v1';
        $tmp = tempnam(dirname($this->statePath), '.witen-maintenance-');
        if ($tmp === false) {
            throw new \RuntimeException('Cannot create maintenance state.');
        }
        try {
            if (
                file_put_contents($tmp, json_encode($state, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), LOCK_EX) === false
                || !chmod($tmp, 0600)
                || !rename($tmp, $this->statePath)
            ) {
                throw new \RuntimeException('Cannot persist maintenance state.');
            }
        } finally {
            if (is_file($tmp)) {
                unlink($tmp);
            }
        }
    }

    private function detail(mixed $value): string
    {
        return substr(
            is_scalar($value) || $value === null
                ? (string) $value
                : (string) json_encode($value, JSON_UNESCAPED_SLASHES),
            0,
            500
        );
    }
}
