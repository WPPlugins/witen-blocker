<?php

declare(strict_types=1);

namespace Witen\Security;

/** Exact addresses assigned to this machine, refreshed without DNS or subprocesses. */
final class LocalAddresses
{
    private \Closure $interfaces;
    private \Closure $clock;
    /** @var array<string, true> */
    private array $addresses = [];
    private ?float $refreshAt = null;

    public function __construct(?callable $interfaces = null, ?callable $clock = null)
    {
        $this->interfaces = \Closure::fromCallable($interfaces ?? static function (): array|false {
            return function_exists('net_get_interfaces') ? @net_get_interfaces() : false;
        });
        $this->clock = \Closure::fromCallable($clock ?? static fn (): float => hrtime(true) / 1e9);
    }

    /** SERVER_ADDR may be supplied by the web server; never pass request headers here. */
    public function contains(string $address, ?string $serverAddress = null): bool
    {
        $key = self::key($address);
        if ($key === null) {
            return false;
        }
        if (NetworkAddress::isLoopbackOrUnspecified($address)) {
            return true;
        }
        if ($serverAddress !== null && $key === self::key($serverAddress)) {
            return true;
        }
        $now = ($this->clock)();
        if ($this->refreshAt === null || $now >= $this->refreshAt) {
            $this->refreshAt = $now + 60;
            try {
                $interfaces = ($this->interfaces)();
            } catch (\Throwable) {
                $interfaces = false;
            }
            // Keep the last successful snapshot on a transient enumeration failure.
            if (is_array($interfaces)) {
                $addresses = [];
                foreach ($interfaces as $interface) {
                    if (!is_array($interface) || !is_array($interface['unicast'] ?? null)) {
                        continue;
                    }
                    foreach ($interface['unicast'] as $unicast) {
                        $candidate = is_array($unicast) ? ($unicast['address'] ?? null) : null;
                        if (!is_string($candidate)) {
                            continue;
                        }
                        // Some platforms append an interface scope to local IPv6 addresses.
                        if (str_contains($candidate, ':')) {
                            $candidate = explode('%', $candidate, 2)[0];
                        }
                        $candidateKey = self::key($candidate);
                        if ($candidateKey !== null) {
                            $addresses[$candidateKey] = true;
                        }
                    }
                }
                $this->addresses = $addresses;
            }
        }
        return isset($this->addresses[$key]);
    }

    private static function key(string $address): ?string
    {
        if (filter_var($address, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        $packed = inet_pton($address);
        if (strlen($packed) === 16 && substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
            $packed = substr($packed, 12);
        }
        return bin2hex($packed);
    }
}
