<?php

declare(strict_types=1);

namespace Witen\Security;

final class QuarantineManager
{
    public function __construct(private readonly string $root, private readonly string $directory)
    {
    }

    public function quarantine(string $relative, string $expectedHash): string
    {
        [$relative, $source] = $this->source($relative);
        if (!preg_match('/^[a-f0-9]{64}$/D', $expectedHash) || !hash_equals($expectedHash, (string) hash_file('sha256', $source))) {
            throw new \InvalidArgumentException('File no longer matches reviewed finding.');
        }
        if (!is_dir($this->directory) && !mkdir($this->directory, 0700, true) && !is_dir($this->directory)) {
            throw new \RuntimeException('Cannot create quarantine.');
        }
        $id = hash('sha256', $relative . "\x00" . $expectedHash);
        $binary = $this->directory . '/' . $id . '.bin';
        $metadata = $this->directory . '/' . $id . '.json';
        if (is_file($binary) || is_file($metadata)) {
            throw new \RuntimeException('Finding already quarantined.');
        }
        if (!rename($source, $binary) || !chmod($binary, 0600)) {
            throw new \RuntimeException('Cannot quarantine file.');
        }
        try {
            $record = [
                'schema_version' => 'witen.quarantine/v1',
                'id' => $id,
                'original_path' => $relative,
                'sha256' => $expectedHash,
                'quarantined_at' => time(),
            ];
            if (
                file_put_contents($metadata, json_encode($record, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), LOCK_EX) === false
                || !chmod($metadata, 0600)
            ) {
                throw new \RuntimeException('Cannot persist quarantine metadata.');
            }
        } catch (\Throwable $exception) {
            rename($binary, $source);
            if (is_file($metadata)) {
                unlink($metadata);
            }
            throw $exception;
        }
        return $id;
    }

    public function restore(string $id): string
    {
        if (!preg_match('/^[a-f0-9]{64}$/D', $id)) {
            throw new \InvalidArgumentException('Invalid quarantine identifier.');
        }
        $binary = $this->directory . '/' . $id . '.bin';
        $metadata = $this->directory . '/' . $id . '.json';
        if (!is_file($metadata)) {
            throw new \RuntimeException('Quarantine metadata unavailable.');
        }
        try {
            $record = json_decode((string) file_get_contents($metadata), true, 16, JSON_THROW_ON_ERROR);
        } catch (\Throwable) {
            throw new \RuntimeException('Quarantine metadata unavailable.');
        }
        if (
            !is_array($record)
            || ($record['schema_version'] ?? '') !== 'witen.quarantine/v1'
            || !hash_equals($id, (string) ($record['id'] ?? ''))
            || !is_file($binary)
            || !hash_equals((string) ($record['sha256'] ?? ''), (string) hash_file('sha256', $binary))
        ) {
            throw new \RuntimeException('Quarantine integrity failed.');
        }
        $relative = $this->relative((string) ($record['original_path'] ?? ''));
        $destination = rtrim($this->root, '/') . '/' . $relative;
        if (file_exists($destination) || !is_dir(dirname($destination)) || !rename($binary, $destination)) {
            throw new \RuntimeException('Cannot safely restore file.');
        }
        unlink($metadata);
        return $relative;
    }

    public function entries(): array
    {
        $entries = [];
        foreach (glob($this->directory . '/*.json') ?: [] as $file) {
            try {
                $record = json_decode((string) file_get_contents($file), true, 16, JSON_THROW_ON_ERROR);
                if (
                    is_array($record)
                    && ($record['schema_version'] ?? '') === 'witen.quarantine/v1'
                    && preg_match('/^[a-f0-9]{64}$/D', (string) ($record['id'] ?? ''))
                ) {
                    $entries[] = $record;
                }
            } catch (\Throwable) {
            }
        }
        return $entries;
    }

    private function source(string $relative): array
    {
        $relative = $this->relative($relative);
        $root = realpath($this->root);
        $source = realpath(rtrim($this->root, '/') . '/' . $relative);
        if (
            $root === false
            || $source === false
            || !is_file($source)
            || is_link($source)
            || !str_starts_with($source, rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)
        ) {
            throw new \InvalidArgumentException('File is outside root or unavailable.');
        }
        return [$relative, $source];
    }

    private function relative(string $path): string
    {
        $path = str_replace('\\', '/', trim($path));
        if ($path === '' || str_starts_with($path, '/') || str_contains($path, '../') || preg_match('/[\x00-\x1f\x7f]/', $path)) {
            throw new \InvalidArgumentException('Invalid quarantine path.');
        }
        return $path;
    }
}
