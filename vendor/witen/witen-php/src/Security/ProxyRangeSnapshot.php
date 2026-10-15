<?php

declare(strict_types=1);

namespace Witen\Security;

/**
 * Validated CDN and proxy edge ranges. A snapshot always holds at least one provider.
 *
 * Each provider's ipv4/ipv6 lists are its edge ranges (class cdn_edge). Providers from a
 * witen.proxy-ranges/v2 payload also carry range_sets (with client_egress ranges), a
 * header table, and proxy-hop JA4 fingerprints; providers from v1 carry ranges only.
 */
final class ProxyRangeSnapshot
{
    public const STATUS_BUNDLED = 'bundled', STATUS_FRESH = 'fresh', STATUS_STALE = 'stale';

    /**
     * @param array<string, array<string, mixed>> $providers
     * @param list<string> $spoofWatch Client-IP header names that are never trusted.
     * @param list<array{role: string, name: string, parse: ?string, trust: string}> $genericHeaders
     */
    public function __construct(
        public readonly array $providers,
        public readonly string $status,
        public readonly int $issuedAt,
        public readonly ?int $expiresAt = null,
        public readonly ?string $version = null,
        public readonly array $spoofWatch = [],
        public readonly array $genericHeaders = [],
        public readonly string $schema = ProxyRangeCatalog::SCHEMA,
    ) {
        if ($providers === [] || !in_array($status, [self::STATUS_BUNDLED, self::STATUS_FRESH, self::STATUS_STALE], true)) {
            throw new \InvalidArgumentException('Invalid proxy range snapshot.');
        }
    }

    /** @return list<string> */
    public function providerIds(): array
    {
        return array_keys($this->providers);
    }

    /** @return list<string> Edge networks of the provider. */
    public function networks(string $provider): array
    {
        $entry = $this->providers[$provider] ?? null;
        return $entry === null ? [] : array_merge($entry['ipv4'], $entry['ipv6']);
    }

    /** @return list<string> Networks of the provider's range sets of this class (cdn_edge returns networks()). */
    public function classNetworks(string $provider, string $class): array
    {
        if ($class === 'cdn_edge') {
            return $this->networks($provider);
        }
        $networks = [];
        foreach ($this->providers[$provider]['range_sets'] ?? [] as $set) {
            if ($set['class'] === $class) {
                array_push($networks, ...$set['ipv4'], ...$set['ipv6']);
            }
        }
        return array_values(array_unique($networks));
    }

    /**
     * The provider's header rows, optionally only one role.
     *
     * @return list<array{role: string, name: string, basis: string, parse: string, client_spoofable: bool, requires: ?string}>
     */
    public function headers(string $provider, ?string $role = null): array
    {
        $rows = $this->providers[$provider]['headers'] ?? [];
        return $role === null ? $rows : array_values(array_filter($rows, static fn (array $row): bool => $row['role'] === $role));
    }

    /** @return list<string> */
    public function proxyHopJa4(string $provider): array
    {
        return $this->providers[$provider]['proxy_hop_ja4'] ?? [];
    }

    /**
     * Whether a JA4 observed on a connection from $peerProvider's edge is that provider's own TLS client.
     * The fingerprint alone never decides: the caller must have matched the peer to the provider's edge ranges.
     */
    public function isProxyHopJa4(string $peerProvider, string $ja4): bool
    {
        return in_array(strtolower($ja4), $this->proxyHopJa4($peerProvider), true);
    }

    public function isStale(): bool
    {
        return $this->status === self::STATUS_STALE;
    }

    /** Summary for status pages; omits the networks themselves. */
    public function toArray(): array
    {
        $counts = [];
        foreach ($this->providers as $id => $entry) {
            $counts[$id] = count($entry['ipv4']) + count($entry['ipv6']);
        }
        return [
            'status' => $this->status,
            'issued_at' => $this->issuedAt,
            'expires_at' => $this->expiresAt,
            'version' => $this->version,
            'providers' => $counts,
        ];
    }
}
