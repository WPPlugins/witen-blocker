<?php

declare(strict_types=1);

namespace Witen\Security;

final class BotIdentityVerifier
{
    /**
     * @param BotCatalog|array{bots?: array<string, array<string, mixed>>} $catalog
     */
    public function __construct(
        private readonly BotCatalog|array $catalog,
        private readonly mixed $dnsResolver = null,
    ) {}

    /** @return array<string, bool|string>|null */
    public function identify(string $ip, string $userAgent): ?array
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $agent = strtolower(substr($userAgent, 0, 1000));
        foreach ($this->bots() as $key => $bot) {
            $ipMatch = $this->networkMatches($ip, $bot);
            $uaMatch = $this->patterns($agent, $bot['ua_patterns'] ?? []);

            if (!empty($bot['authoritative']) && $ipMatch) {
                return $this->result((string) $key, $bot, 'verified_ip');
            }
            if (!$uaMatch) {
                continue;
            }
            if ($ipMatch) {
                return $this->result((string) $key, $bot, 'verified_ip_and_ua');
            }
            if (($bot['rdns_patterns'] ?? []) !== [] && $this->dns($ip, $bot['rdns_patterns'])) {
                return $this->result((string) $key, $bot, 'verified_rdns');
            }

            return $this->result((string) $key, $bot, 'claimed_only', false);
        }

        return null;
    }

    public function claimedIdentity(string $userAgent): ?string
    {
        $agent = strtolower(substr($userAgent, 0, 1000));
        foreach ($this->bots() as $key => $bot) {
            if ($this->patterns($agent, $bot['ua_patterns'] ?? [])) {
                return (string) $key;
            }
        }

        return null;
    }

    public function isAuthoritative(string $key): bool
    {
        return !empty($this->bots()[$key]['authoritative']);
    }

    public function scoreClaim(
        string $ip,
        string $key,
        string $userAgent = '',
        string $reverseDns = '',
    ): float {
        $bot = $this->bots()[$key] ?? null;
        if (!is_array($bot) || filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return 0.0;
        }

        $score = 0.0;
        if ($this->networkMatches($ip, $bot)) {
            $score += !empty($bot['authoritative']) ? 0.5 : 0.2;
        }
        if ($userAgent !== '' && $this->patterns(strtolower(substr($userAgent, 0, 1000)), $bot['ua_patterns'] ?? [])) {
            $score += 0.3;
        }
        if ($reverseDns !== '' && $this->hostname(strtolower(rtrim($reverseDns, '.')), $bot['rdns_patterns'] ?? [])) {
            $score += 0.2;
        }

        return min($score, 1.0);
    }

    /** @param array<string, mixed> $bot */
    private function networkMatches(string $ip, array $bot): bool
    {
        foreach (array_merge($bot['ipv4'] ?? [], $bot['ipv6'] ?? []) as $network) {
            if (is_string($network) && NetworkAddress::contains($network, $ip)) {
                return true;
            }
        }

        return false;
    }

    /** @param list<string> $patterns */
    private function dns(string $ip, array $patterns): bool
    {
        if (!is_callable($this->dnsResolver)) {
            return false;
        }
        $resolved = ($this->dnsResolver)($ip);
        if (!is_array($resolved)
            || !is_string($resolved['hostname'] ?? null)
            || !is_array($resolved['addresses'] ?? null)
        ) {
            return false;
        }

        $host = strtolower(rtrim($resolved['hostname'], '.'));
        if (!$this->hostname($host, $patterns)) {
            return false;
        }
        foreach ($resolved['addresses'] as $address) {
            if (is_string($address)
                && filter_var($address, FILTER_VALIDATE_IP) !== false
                && hash_equals((string) inet_pton($ip), (string) inet_pton($address))
            ) {
                return true;
            }
        }

        return false;
    }

    /** @param list<string> $patterns */
    private function patterns(string $value, array $patterns): bool
    {
        foreach ($patterns as $pattern) {
            $pattern = strtolower((string) $pattern);
            if ($pattern === '') {
                continue;
            }
            if (strpbrk($pattern, '*?') !== false) {
                $expression = '/^' . str_replace(
                    ['\\*', '\\?'],
                    ['.*', '.'],
                    preg_quote($pattern, '/'),
                ) . '$/D';
                if (preg_match($expression, $value) === 1) {
                    return true;
                }
            } elseif (str_contains($value, $pattern)) {
                return true;
            }
        }

        return false;
    }

    /** @param list<string> $patterns */
    private function hostname(string $host, array $patterns): bool
    {
        foreach ($patterns as $pattern) {
            $suffix = strtolower(ltrim((string) $pattern, '*.'));
            if ($suffix !== '' && ($host === $suffix || str_ends_with($host, '.' . $suffix))) {
                return true;
            }
        }

        return false;
    }

    /** @return array<string, array<string, mixed>> */
    private function bots(): array
    {
        $snapshot = $this->catalog instanceof BotCatalog
            ? $this->catalog->snapshot()
            : $this->catalog;

        return is_array($snapshot['bots'] ?? null) ? $snapshot['bots'] : [];
    }

    /**
     * @param array<string, mixed> $bot
     * @return array<string, bool|string>
     */
    private function result(
        string $key,
        array $bot,
        string $evidence,
        bool $verified = true,
    ): array {
        return [
            'key' => $key,
            'name' => (string) ($bot['name'] ?? $key),
            'category' => (string) ($bot['category'] ?? 'crawler'),
            'verified' => $verified,
            'evidence' => $evidence,
            'default_allowed' => !empty($bot['default_allowed']),
            'default_blocked' => !empty($bot['default_blocked']),
        ];
    }
}
