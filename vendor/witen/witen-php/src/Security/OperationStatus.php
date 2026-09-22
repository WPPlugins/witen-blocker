<?php

declare(strict_types=1);

namespace Witen\Security;

/** Bounded per-operation history; failures never erase the last successful run. */
final class OperationStatus
{
    public function __construct(private readonly string $path)
    {
    }

    public function snapshot(): array
    {
        try {
            return ['available' => true] + $this->read();
        } catch (\Throwable) {
            return ['available' => false, 'operations' => []];
        }
    }

    /** Each callback returns false on failure, or a nonnegative count/true on success. */
    public function run(array $operations, ?int $now = null): array
    {
        $now ??= time();
        if ($now < 1 || count($operations) > 32) {
            throw new \InvalidArgumentException('Invalid operation batch.');
        }
        foreach ($operations as $name => $callback) {
            if (!is_string($name) || !preg_match('/^[a-z][a-z0-9_]{0,63}$/D', $name) || !is_callable($callback)) {
                throw new \InvalidArgumentException('Invalid operation.');
            }
        }
        $directory = dirname($this->path);
        if (!is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) {
            throw new \RuntimeException('Cannot create status directory.');
        }
        if (is_link($this->path) || is_link($this->path . '.lock')) {
            throw new \RuntimeException('Status paths must not be symlinks.');
        }
        $lock = fopen($this->path . '.lock', 'c');
        if ($lock === false) {
            throw new \RuntimeException('Cannot lock operation status.');
        }
        try {
            if (!flock($lock, LOCK_EX | LOCK_NB)) {
                return ['status' => 'running', 'operations' => []];
            }
            $state = $this->read();
            if (count(array_unique(array_merge(array_keys($state['operations']), array_keys($operations)))) > 32) {
                throw new \RuntimeException('Operation status is at capacity.');
            }
            $ok = true;
            foreach ($operations as $name => $callback) {
                $entry = $state['operations'][$name] ?? ['last_success' => null];
                $entry = ['status' => 'running', 'last_attempt' => $now, 'last_success' => $entry['last_success'], 'count' => null];
                $state['operations'][$name] = $entry;
                $this->write($state);
                try {
                    $result = $callback();
                    $success = $result === true || (is_int($result) && $result >= 0);
                } catch (\Throwable) {
                    // Do not persist exception messages: transports may embed credentials.
                    $success = false;
                    $result = null;
                }
                $entry['status'] = $success ? 'success' : 'failed';
                if ($success) {
                    $entry['last_success'] = $now;
                    $entry['count'] = is_int($result) ? $result : null;
                }
                $ok = $ok && $success;
                $state['operations'][$name] = $entry;
                $this->write($state);
            }
            return ['status' => $ok ? 'ok' : 'degraded', 'operations' => $state['operations']];
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private function read(): array
    {
        if (is_link($this->path)) {
            throw new \RuntimeException('Invalid status path.');
        }
        if (!file_exists($this->path)) {
            return ['schema' => 'witen.operation-status/v1', 'operations' => []];
        }
        $body = file_get_contents($this->path, false, null, 0, 65537);
        if ($body === false || strlen($body) > 65536) {
            throw new \RuntimeException('Status is unreadable or exceeds limits.');
        }
        $state = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
        if (($state['schema'] ?? '') !== 'witen.operation-status/v1' || !is_array($state['operations'] ?? null) || count($state['operations']) > 32) {
            throw new \RuntimeException('Invalid operation status schema.');
        }
        foreach ($state['operations'] as $name => $entry) {
            if (
                !preg_match('/^[a-z][a-z0-9_]{0,63}$/D', (string) $name) || !is_array($entry)
                || !in_array($entry['status'] ?? null, ['running', 'success', 'failed'], true)
                || !is_int($entry['last_attempt'] ?? null) || $entry['last_attempt'] < 1
            ) {
                throw new \RuntimeException('Invalid operation status entry.');
            }
            foreach (['last_success', 'count'] as $key) {
                if (!array_key_exists($key, $entry) || !($entry[$key] === null || (is_int($entry[$key]) && $entry[$key] >= 0))) {
                    throw new \RuntimeException('Invalid operation status value.');
                }
            }
        }
        return $state;
    }

    private function write(array $state): void
    {
        $temporary = tempnam(dirname($this->path), '.witen-status-');
        if ($temporary === false) {
            throw new \RuntimeException('Cannot stage operation status.');
        }
        try {
            $body = json_encode($state, JSON_THROW_ON_ERROR);
            if (strlen($body) > 65536 || !chmod($temporary, 0600) || file_put_contents($temporary, $body) !== strlen($body) || !rename($temporary, $this->path)) {
                throw new \RuntimeException('Cannot persist operation status.');
            }
        } finally {
            if (is_file($temporary)) {
                unlink($temporary);
            }
        }
    }
}
