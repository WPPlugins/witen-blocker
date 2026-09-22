<?php

declare(strict_types=1);

namespace Witen\Security;

final class FileIntegrityMonitor
{
    public function __construct(private readonly string $root, private readonly string $manifestPath)
    {
    }

    /** Compatibility API: initialize on first use, or explicitly refresh. */
    public function inspect(array $relativePaths, bool $refresh = false): array
    {
        $directory = dirname($this->manifestPath);
        if (!is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) {
            throw new \RuntimeException('Cannot create integrity directory.');
        }
        if (is_link($this->manifestPath) || is_link($this->manifestPath . '.lock')) {
            throw new \RuntimeException('Integrity state must not be symlinked.');
        }
        $lock = fopen($this->manifestPath . '.lock', 'c');
        if ($lock === false) {
            throw new \RuntimeException('Cannot lock integrity state.');
        }
        try {
            if (!flock($lock, LOCK_EX | LOCK_NB)) {
                throw new \RuntimeException('An integrity operation is already running.');
            }
            $current = $this->hashes($relativePaths);
            $baseline = $this->read();
            if ($baseline === null || $refresh) {
                if (in_array(null, $current, true) || $current === []) {
                    throw new \RuntimeException('A baseline requires readable files.');
                }
                $this->write($current);
                return ['status' => $baseline === null ? 'initialized' : 'refreshed', 'changed' => [], 'missing' => [], 'added' => [], 'checked' => count($current), 'checked_at' => time()];
            }
            return $this->difference($baseline, $current);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** Comparison never creates or updates the baseline. */
    public function compare(array $relativePaths): array
    {
        $baseline = $this->read();
        if ($baseline === null) {
            return ['status' => 'no_baseline', 'changed' => [], 'missing' => [], 'added' => [], 'checked' => 0, 'checked_at' => time()];
        }
        return $this->difference($baseline, $this->hashes($relativePaths));
    }

    public function baseline(): array
    {
        $baseline = $this->read();
        return ['exists' => $baseline !== null, 'files' => count($baseline ?? [])];
    }

    private function difference(array $baseline, array $current): array
    {
        $changed = $missing = $added = [];
        foreach ($baseline as $path => $hash) {
            if (!isset($current[$path])) {
                $missing[] = $path;
            } elseif (!is_string($hash) || !hash_equals($hash, $current[$path])) {
                $changed[] = $path;
            }
        }
        foreach ($current as $path => $hash) {
            if ($hash !== null && !array_key_exists($path, $baseline)) {
                $added[] = $path;
            }
        }
        return ['status' => $changed === [] && $missing === [] && $added === [] ? 'clean' : 'warning', 'changed' => $changed, 'missing' => $missing, 'added' => $added, 'checked' => count($current), 'checked_at' => time()];
    }

    private function validatePath(mixed $relative): string
    {
        if (
            !is_string($relative) || $relative === '' || strlen($relative) > 1024 || str_contains($relative, '\\')
            || str_starts_with($relative, '/') || preg_match('/[\x00-\x1f\x7f]/', $relative)
            || array_intersect(explode('/', $relative), ['', '.', '..']) !== []
        ) {
            throw new \InvalidArgumentException('Integrity path escapes root.');
        }
        return $relative;
    }

    private function hashes(array $relativePaths): array
    {
        $root = realpath($this->root);
        if ($root === false || count($relativePaths) > 20000) {
            throw new \InvalidArgumentException('Invalid integrity boundary.');
        }
        $current = [];
        foreach ($relativePaths as $relative) {
            $relative = $this->validatePath($relative);
            $path = $root;
            foreach (explode('/', $relative) as $component) {
                $path .= '/' . $component;
                if (is_link($path)) {
                    throw new \InvalidArgumentException('Integrity paths must not contain symlinks.');
                }
            }
            if (!file_exists($path)) {
                $current[$relative] = null;
                continue;
            }
            if (!is_file($path) || !is_readable($path) || filesize($path) > 8388608) {
                throw new \RuntimeException('An integrity file is unreadable or exceeds 8 MB.');
            }
            $hash = hash_file('sha256', $path);
            if ($hash === false) {
                throw new \RuntimeException('Unable to hash integrity file.');
            }
            $current[$relative] = $hash;
        }
        ksort($current);
        return $current;
    }

    private function read(): ?array
    {
        if (is_link($this->manifestPath)) {
            throw new \RuntimeException('Invalid integrity state path.');
        }
        if (!file_exists($this->manifestPath)) {
            return null;
        }
        $body = file_get_contents($this->manifestPath, false, null, 0, 4194305);
        if ($body === false || strlen($body) > 4194304) {
            throw new \RuntimeException('Integrity baseline is unreadable or exceeds limits.');
        }
        $value = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
        if (!is_array($value) || count($value) > 20000) {
            throw new \RuntimeException('Invalid integrity baseline.');
        }
        foreach ($value as $path => $hash) {
            $this->validatePath($path);
            if ($hash !== null && (!is_string($hash) || !preg_match('/^[a-f0-9]{64}$/D', $hash))) {
                throw new \RuntimeException('Invalid integrity hash.');
            }
        }
        return $value;
    }

    private function write(array $value): void
    {
        $tmp = tempnam(dirname($this->manifestPath), '.witen-integrity-');
        if ($tmp === false) {
            throw new \RuntimeException('Cannot create integrity manifest.');
        }
        try {
            $body = json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
            if (strlen($body) > 4194304 || !chmod($tmp, 0600) || file_put_contents($tmp, $body) !== strlen($body) || !rename($tmp, $this->manifestPath)) {
                throw new \RuntimeException('Cannot persist integrity manifest.');
            }
        } finally {
            if (is_file($tmp)) {
                unlink($tmp);
            }
        }
    }
}
