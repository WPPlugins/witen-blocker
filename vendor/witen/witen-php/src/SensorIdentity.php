<?php

declare(strict_types=1);

namespace Witen;

/** Persist a sensor identity even when its host application has no instance ID. */
final class SensorIdentity
{
    public static function resolve(string $path, string $preferred = '', string $prefix = 'sensor'): string
    {
        if ($path === '' || str_contains($path, "\0") || !preg_match('/^[a-z][a-z0-9-]{0,30}$/D', $prefix)) {
            throw new \InvalidArgumentException('Invalid sensor identity path or prefix.');
        }
        $directory = dirname($path);
        for ($component = $directory; $component !== dirname($component); $component = dirname($component)) {
            if (is_link($component)) {
                throw new \RuntimeException('Sensor identity paths must not be symbolic links.');
            }
        }
        if (is_link($path) || is_link($path . '.lock')) {
            throw new \RuntimeException('Sensor identity paths must not be symbolic links.');
        }
        if (!is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) {
            throw new \RuntimeException('Cannot create sensor identity directory.');
        }
        $lock = fopen($path . '.lock', 'c');
        if ($lock === false) {
            throw new \RuntimeException('Cannot open sensor identity lock.');
        }
        try {
            if (!chmod($path . '.lock', 0600) || !flock($lock, LOCK_EX)) {
                throw new \RuntimeException('Cannot lock sensor identity.');
            }
            clearstatcache(true, $path);
            if (file_exists($path)) {
                if (!is_file($path) || !is_readable($path) || filesize($path) > 129) {
                    throw new \RuntimeException('Cannot read the saved sensor identity.');
                }
                $identity = trim((string) file_get_contents($path));
                self::validate($identity);
                return $identity;
            }
            if ($preferred !== '') {
                self::validate($preferred);
            }
            $identity = $preferred !== '' ? $preferred : $prefix . '-' . bin2hex(random_bytes(16));
            $temporary = tempnam($directory, '.sensor-identity-');
            if ($temporary === false) {
                throw new \RuntimeException('Cannot create sensor identity file.');
            }
            try {
                if (!chmod($temporary, 0600) || file_put_contents($temporary, $identity . "\n", LOCK_EX) === false || !rename($temporary, $path)) {
                    throw new \RuntimeException('Cannot persist sensor identity.');
                }
            } finally {
                if (file_exists($temporary)) {
                    unlink($temporary);
                }
            }
            return $identity;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private static function validate(string $identity): void
    {
        if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/D', $identity)) {
            throw new \InvalidArgumentException('Invalid sensor identity.');
        }
    }
}
