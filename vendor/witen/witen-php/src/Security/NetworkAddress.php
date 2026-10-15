<?php
declare(strict_types=1);

namespace Witen\Security;

final class NetworkAddress
{
    /** Exclude this machine's own addresses from request enforcement and threat telemetry. */
    public static function isLocalMachine(string $address): bool
    {
        static $local = null;
        $local ??= new LocalAddresses();
        $serverAddress = $_SERVER['SERVER_ADDR'] ?? null;
        return $local->contains($address, is_string($serverAddress) ? $serverAddress : null);
    }

    /** Localhost and unspecified addresses cannot identify a remote HTTP client. */
    public static function isLoopbackOrUnspecified(string $address): bool
    {
        if (filter_var($address, FILTER_VALIDATE_IP) === false) {
            return false;
        }
        $packed = inet_pton($address);
        if (strlen($packed) === 16 && substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
            $packed = substr($packed, 12);
        }
        if (strlen($packed) === 4) {
            return $packed === str_repeat("\0", 4) || ord($packed[0]) === 127;
        }
        return $packed === str_repeat("\0", 16) || $packed === str_repeat("\0", 15) . "\x01";
    }

    public static function normalize(string $value): string
    {
        $value = trim($value);
        if ($value === '' || preg_match('/[\x00-\x20\x7f]/', $value)) {
            throw new \InvalidArgumentException('Expected a valid IPv4, IPv6, or CIDR network.');
        }
        [$address, $prefix] = array_pad(explode('/', $value, 2), 2, null);
        $packed = inet_pton($address);
        if ($packed === false) {
            throw new \InvalidArgumentException('Expected a valid IPv4, IPv6, or CIDR network.');
        }
        $bits = strlen($packed) * 8;
        if ($prefix === null) return (string) inet_ntop($packed);
        if ($prefix === '' || !ctype_digit($prefix) || (string) (int) $prefix !== $prefix || (int) $prefix > $bits) {
            throw new \InvalidArgumentException('Expected a valid IPv4, IPv6, or CIDR network.');
        }
        $prefixLength = (int) $prefix;
        $network = inet_ntop(self::masked($packed, $prefixLength));
        if ($network === false) throw new \InvalidArgumentException('Unable to normalize network.');
        return $network . '/' . $prefixLength;
    }

    public static function contains(string $network, string $address): bool
    {
        try {
            $network = self::normalize($network);
            $address = self::normalize($address);
        } catch (\InvalidArgumentException) {
            return false;
        }
        if (str_contains($address, '/')) return false;
        [$base, $prefix] = array_pad(explode('/', $network, 2), 2, null);
        $packedBase = (string) inet_pton($base);
        $packedAddress = (string) inet_pton($address);
        $bits = $prefix === null ? strlen($packedBase) * 8 : (int) $prefix;
        // Dual-stack sockets report IPv4 peers as ::ffff:a.b.c.d. Compare those in
        // IPv4 form so IPv4 networks match them, and IPv4-mapped networks match
        // plain IPv4 addresses. Other IPv6 networks keep the 16-byte form.
        if (self::isMapped($packedBase) && $bits >= 96) {
            $packedBase = substr($packedBase, 12);
            $bits -= 96;
        }
        if (strlen($packedBase) === 4 && self::isMapped($packedAddress)) {
            $packedAddress = substr($packedAddress, 12);
        }
        return strlen($packedBase) === strlen($packedAddress)
            && hash_equals(self::masked($packedBase, $bits), self::masked($packedAddress, $bits));
    }

    /** Return the canonical address, unwrapping IPv4-mapped IPv6, or null when invalid. */
    public static function canonical(string $address): ?string
    {
        if (filter_var($address, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        $packed = (string) inet_pton($address);
        if (self::isMapped($packed)) {
            $packed = substr($packed, 12);
        }
        return (string) inet_ntop($packed);
    }

    private static function isMapped(string $packed): bool
    {
        return strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff");
    }

    /** @return list<string> */
    public static function parseLines(string $body, int $maximum = 100000): array
    {
        if ($maximum < 1 || $maximum > 100000) throw new \InvalidArgumentException('Invalid network list bound.');
        $networks = [];
        foreach (preg_split('/\R/', substr($body, 0, 8 * 1024 * 1024)) ?: [] as $line) {
            $line = trim($line);
            if ($line === '') continue;
            try { $networks[self::normalize($line)] = true; } catch (\InvalidArgumentException) { continue; }
            if (count($networks) >= $maximum) break;
        }
        return array_keys($networks);
    }

    private static function masked(string $packed, int $prefix): string
    {
        $result = '';
        foreach (unpack('C*', $packed) ?: [] as $index => $byte) {
            $remaining = $prefix - (($index - 1) * 8);
            $mask = $remaining >= 8 ? 255 : ($remaining <= 0 ? 0 : (255 << (8 - $remaining)) & 255);
            $result .= chr($byte & $mask);
        }
        return $result;
    }
}
