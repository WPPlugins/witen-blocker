<?php

declare(strict_types=1);

namespace Witen\Transport;

/** Host-provisioned, per-installation credentials for the Warden plugin socket. */
final class LocalSocketCredential
{
    public static function read(string $path): string
    {
        if ($path === '' || strlen($path) > 4096 || $path[0] !== '/' || str_contains($path, "\0")) {
            throw new \RuntimeException('Configure an absolute path to the private Warden caller credential.');
        }
        for ($component = $path; $component !== '/'; $component = dirname($component)) {
            clearstatcache(true, $component);
            if (is_link($component)) {
                throw new \RuntimeException('Warden caller credentials must not use symbolic links.');
            }
        }
        clearstatcache(true, $path);
        $before = @lstat($path);
        if ($before === false || ($before['mode'] & 0170000) !== 0100000 || ($before['mode'] & 0077) !== 0
            || $before['size'] > 128 || (function_exists('posix_geteuid') && $before['uid'] !== posix_geteuid())) {
            throw new \RuntimeException('The Warden caller credential must be a private file owned by this PHP account.');
        }
        $file = @fopen($path, 'rb');
        if ($file === false) {
            throw new \RuntimeException('The Warden caller credential is unavailable to this PHP account.');
        }
        try {
            $stat = fstat($file);
            if ($stat === false || $stat['dev'] !== $before['dev'] || $stat['ino'] !== $before['ino'] || ($stat['mode'] & 0170000) !== 0100000 || ($stat['mode'] & 0077) !== 0
                || $stat['size'] > 128 || (function_exists('posix_geteuid') && $stat['uid'] !== posix_geteuid())) {
                throw new \RuntimeException('The Warden caller credential must be a private file owned by this PHP account.');
            }
            $token = stream_get_contents($file, 129);
        } finally {
            fclose($file);
        }
        if (!is_string($token) || !preg_match('/^wlc-[A-Za-z0-9_-]{43}\n?$/D', $token)) {
            throw new \RuntimeException('The Warden caller credential is invalid.');
        }
        return rtrim($token, "\n");
    }
}
