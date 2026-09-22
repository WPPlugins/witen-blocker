<?php

declare(strict_types=1);

namespace Witen\Cache;

class FileCache
{
    private string $directory;
    private int $defaultTtl;
    private int $dirMode;

    public function __construct(string $directory, int $defaultTtl = 300, int $dirMode = 0750)
    {
        if (!is_dir($directory)) {
            @mkdir($directory, $dirMode, true);
            clearstatcache(true, $directory);
            if (!is_dir($directory)) {
                throw new \RuntimeException("Cache directory does not exist and could not be created: $directory");
            }
        }

        $this->directory = rtrim($directory, '/');
        $this->defaultTtl = $defaultTtl;
        $this->dirMode = $dirMode;
    }

    public function get(string $key): ?string
    {
        return $this->getWithExpiryCheck($key, $this->defaultTtl);
    }

    public function getDefaultTtl(): int
    {
        return $this->defaultTtl;
    }

    public function getWithTtl(string $key, int $ttl): ?string
    {
        return $this->getWithExpiryCheck($key, $ttl);
    }

    /**
     * Return the age of a cache entry in seconds, regardless of its TTL.
     * A missing or unreadable entry returns null.
     */
    public function age(string $key): ?int
    {
        $path = $this->path($key);
        clearstatcache(true, $path);
        if (!is_file($path)) {
            return null;
        }
        $mtime = filemtime($path);
        if ($mtime === false) {
            return null;
        }
        return max(0, time() - $mtime);
    }

    /**
     * Run one callback while holding an exclusive per-key lock.
     *
     * The lock file is intentionally retained so concurrent workers can
     * safely coordinate without racing to create or remove it. The callback
     * result is returned unchanged; null means the lock could not be opened.
     */
    public function withLock(string $key, callable $callback, bool $wait = true): mixed
    {
        $lockPath = $this->path($key) . '.lock';
        $handle = fopen($lockPath, 'c');
        if ($handle === false) {
            return null;
        }

        $flags = LOCK_EX | ($wait ? 0 : LOCK_NB);
        if (!flock($handle, $flags)) {
            fclose($handle);
            return null;
        }

        try {
            return $callback();
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }

    private function getWithExpiryCheck(string $key, int $ttl): ?string
    {
        $path = $this->path($key);

        if (!file_exists($path)) {
            return null;
        }

        $mtime = filemtime($path);
        if ($mtime === false || (time() - $mtime) >= $ttl) {
            // Do not unlink — another process may have written a fresh entry
            // between our mtime check and now. Let set() overwrite it.
            return null;
        }

        $fh = fopen($path, 'rb');
        if ($fh === false) {
            return null;
        }

        try {
            if (!flock($fh, LOCK_SH)) {
                return null;
            }
            $content = stream_get_contents($fh);
            return $content !== false ? $content : null;
        } finally {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
    }

    public function set(string $key, string $value): bool
    {
        $path = $this->path($key);
        $dir = dirname($path);

        if (!is_dir($dir) && !mkdir($dir, $this->dirMode, true)) {
            return false;
        }

        // Write to temp file then rename atomically.
        $tmpPath = $path . '.' . bin2hex(random_bytes(4)) . '.tmp';
        $written = file_put_contents($tmpPath, $value, LOCK_EX);
        if ($written === false) {
            return false;
        }

        if (!rename($tmpPath, $path)) {
            unlink($tmpPath);
            return false;
        }

        return true;
    }

    public function delete(string $key): bool
    {
        $path = $this->path($key);
        if (!file_exists($path)) {
            return true;
        }
        return unlink($path);
    }

    /**
     * Return the cached value regardless of TTL.
     * Used in fail-closed mode when the collector is unreachable.
     * Returns null if no cache file exists at all.
     */
    public function getStale(string $key): ?string
    {
        $path = $this->path($key);
        if (!file_exists($path)) {
            return null;
        }
        $fh = fopen($path, 'rb');
        if ($fh === false) {
            return null;
        }
        try {
            if (!flock($fh, LOCK_SH)) {
                return null;
            }
            $content = stream_get_contents($fh);
            return $content !== false ? $content : null;
        } finally {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
    }

    /** Bounded metadata and content snapshot without expiry side effects. */
    public function snapshot(string $key, int $maximumBytes = 8388608, ?int $now = null): array
    {
        if ($maximumBytes < 1 || $maximumBytes > 16777216) {
            throw new \InvalidArgumentException('Invalid cache snapshot size.');
        }
        $path = $this->path($key);
        if (is_link($path)) {
            return ['status' => 'unavailable'];
        }
        if (!file_exists($path)) {
            return ['status' => 'missing'];
        }
        $handle = @fopen($path, 'rb');
        if ($handle === false) {
            return ['status' => 'unavailable'];
        }
        try {
            if (!flock($handle, LOCK_SH)) {
                return ['status' => 'unavailable'];
            }
            $stat = fstat($handle);
            $body = stream_get_contents($handle, $maximumBytes + 1);
            if ($stat === false || $body === false || strlen($body) > $maximumBytes) {
                return ['status' => 'unavailable'];
            }
            return ['status' => (($now ?? time()) - $stat['mtime']) >= $this->defaultTtl ? 'expired' : 'current',
                'updated_at' => $stat['mtime'], 'expires_at' => $stat['mtime'] + $this->defaultTtl, 'body' => $body];
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }

    private function path(string $key): string
    {
        $key = trim($key);
        if ($key === '') {
            $key = 'empty';
        }
        if (strlen($key) > 200) {
            $key = substr($key, 0, 200);
        }
        $safeKey = preg_replace('/[^a-zA-Z0-9._-]/', '_', $key);
        $hash = substr(hash('sha256', $key), 0, 16);
        return $this->directory . '/' . $hash . '_' . $safeKey . '.cache';
    }
}
