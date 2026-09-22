<?php

declare(strict_types=1);

namespace Witen;

use Witen\Transport\TransportInterface;

final class SensorCredential
{
    public static function resolve(array $config, TransportInterface $transport): string
    {
        $configured = trim((string) ($config['api_key'] ?? ''));
        if ($configured !== '') {
            if (!str_starts_with($configured, 'wts-')) {
                throw new \InvalidArgumentException(
                    'api_key must be a per-installation wts- credential; use enrollment_token for initial setup'
                );
            }
            return $configured;
        }

        $path = (string) ($config['credential_file'] ?? '');
        if ($path !== '' && is_file($path)) {
            return self::read($path);
        }

        $token = trim((string) ($config['enrollment_token'] ?? ''));
        $sensorId = trim((string) ($config['site_id'] ?? $config['node_id'] ?? ''));
        if ($token === '') {
            return '';
        }
        if (!str_starts_with($token, 'wte-') || $sensorId === '' || $path === '') {
            throw new \InvalidArgumentException(
                'enrollment_token, site_id, and credential_file are required for initial enrollment'
            );
        }

        $directory = dirname($path);
        if (!is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) {
            throw new \RuntimeException('failed to create sensor credential directory');
        }
        $lock = fopen($path . '.lock', 'c');
        if ($lock === false || !chmod($path . '.lock', 0600) || !flock($lock, LOCK_EX)) {
            if (is_resource($lock)) {
                fclose($lock);
            }
            throw new \RuntimeException('failed to lock sensor enrollment');
        }
        try {
            if (is_file($path)) {
                return self::read($path);
            }
            $body = json_encode([
                'enrollment_token' => $token,
                'sensor_id' => $sensorId,
            ], JSON_THROW_ON_ERROR);
            $response = $transport->request(
                'POST',
                '/api/v1/enrollments/exchange',
                $body
            );
            if ($response === false) {
                throw new \RuntimeException(
                    'sensor enrollment failed: ' . ($transport->getLastError() ?? 'collector request failed')
                );
            }
            $decoded = json_decode($response, true, 8, JSON_THROW_ON_ERROR);
            $credential = is_array($decoded)
                ? trim((string) ($decoded['sensor_credential'] ?? ''))
                : '';
            self::assertCredential($credential);
            self::write($path, $credential);
            return $credential;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    public static function read(string $path): string
    {
        $perms = fileperms($path);
        if ($perms === false || ($perms & 0077) !== 0) {
            throw new \RuntimeException(
                'sensor credential file must not be accessible by group or others'
            );
        }
        $credential = trim((string) file_get_contents($path));
        self::assertCredential($credential);
        return $credential;
    }

    public static function write(string $path, string $credential): void
    {
        self::assertCredential($credential);
        $directory = dirname($path);
        if (!is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) {
            throw new \RuntimeException('failed to create sensor credential directory');
        }
        $temporary = tempnam($directory, '.witen-credential-');
        if ($temporary === false) {
            throw new \RuntimeException('failed to create temporary credential file');
        }
        try {
            if (file_put_contents($temporary, $credential . "\n", LOCK_EX) === false) {
                throw new \RuntimeException('failed to write sensor credential');
            }
            if (!chmod($temporary, 0600)) {
                throw new \RuntimeException('failed to restrict sensor credential permissions');
            }
            if (!rename($temporary, $path)) {
                throw new \RuntimeException('failed to install sensor credential atomically');
            }
        } finally {
            if (is_file($temporary)) {
                @unlink($temporary);
            }
        }
    }

    private static function assertCredential(string $credential): void
    {
        if (!str_starts_with($credential, 'wts-')
            || strlen($credential) > 128
            || preg_match('/[\x00-\x20\x7f]/', $credential)
        ) {
            throw new \UnexpectedValueException('invalid sensor credential');
        }
    }
}
