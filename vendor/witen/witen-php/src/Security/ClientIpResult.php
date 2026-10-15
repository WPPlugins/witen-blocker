<?php

declare(strict_types=1);

namespace Witen\Security;

/**
 * The outcome of ClientIpResolver::resolve(). Addresses are canonical, with IPv4-mapped IPv6 unwrapped.
 *
 * ip is the address the request is attributed to for logging; it may be a proxy or CDN edge.
 * clientIp is the visitor's own address, or null when the resolver could not name a client
 * that is not proxy infrastructure (an edge, a trusted proxy, edge-compute egress, or an
 * unresolved chain). Bans, lockouts, and enforcement requests require isEnforceable().
 */
final class ClientIpResult
{
    /** The peer is not a trusted proxy; forwarded headers were ignored. */
    public const STATUS_DIRECT = 'direct';
    /** A trusted proxy supplied a client address that is not itself trusted. */
    public const STATUS_RESOLVED = 'resolved';
    /** Every forwarded hop was trusted; ip is the leftmost one. */
    public const STATUS_ALL_TRUSTED = 'all_trusted';
    /** A trusted proxy supplied no usable client address; ip is the last trusted hop. */
    public const STATUS_UNRESOLVED = 'unresolved';
    /** REMOTE_ADDR is missing or malformed; ip is null. */
    public const STATUS_INVALID_PEER = 'invalid_peer';
    /** A CDN edge relayed an edge-compute subrequest (for example a Cloudflare Worker); the actor is the tenant, not an address. */
    public const STATUS_EDGE_COMPUTE = 'edge_compute';

    public const SOURCE_PEER = 'peer', SOURCE_PROVIDER_HEADER = 'provider_header', SOURCE_FORWARDED_FOR = 'forwarded_for';
    public const SOURCE_FORWARDED = 'forwarded', SOURCE_REAL_IP = 'x_real_ip';

    public const SIGNAL_CDN_PEER_UNTRUSTED = 'cdn_peer_untrusted';
    public const SIGNAL_FORWARDED_FROM_UNTRUSTED = 'forwarded_from_untrusted';
    public const SIGNAL_TRUSTED_WITHOUT_CLIENT = 'trusted_without_client';
    /** The client came from a header the client can also set (Fastly-Client-IP, Akamai True-Client-IP) because X-Forwarded-For gave none. */
    public const SIGNAL_SPOOFABLE_CLIENT_HEADER = 'spoofable_client_header';

    /** Proxy classes from witen.proxy-ranges/v2, plus the customer's own proxies. */
    public const CLASS_CDN_EDGE = 'cdn_edge', CLASS_EDGE_COMPUTE_EGRESS = 'edge_compute_egress', CLASS_CLIENT_EGRESS = 'client_egress';
    public const CLASS_OPERATOR_PROXY = 'operator_proxy';
    /** eventFields() keys copied from provider headers: labels only, never used for trust or enforcement. */
    public const PROVIDER_SUPPLIED = [
        'request_id', 'edge_location', 'edge_server', 'edge_loop_count', 'provider_country', 'provider_region', 'provider_tls_ja3', 'provider_tls_ja4',
    ];

    /**
     * @param list<string> $signals
     * @param list<string> $headerSpoof Names of provider client-IP and spoof-watch headers sent by a peer that is not a proxy.
     */
    public function __construct(
        public readonly ?string $ip,
        public readonly ?string $peer,
        public readonly string $status,
        public readonly string $source,
        public readonly ?string $provider = null,
        public readonly ?string $knownProvider = null,
        public readonly ?string $header = null,
        public readonly int $hops = 0,
        public readonly bool $enforceable = false,
        public readonly ?string $peerScope = null,
        public readonly array $signals = [],
        public readonly ?string $clientIp = null,
        public readonly ?string $edgeIp = null,
        public readonly ?string $proxyClass = null,
        public readonly ?string $requestId = null,
        public readonly ?string $edgeLocation = null,
        public readonly ?string $providerCountry = null,
        public readonly ?string $tenant = null,
        public readonly ?string $tlsJa3 = null,
        public readonly ?string $tlsJa4 = null,
        public readonly array $headerSpoof = [],
        public readonly ?string $edgeServer = null,
        public readonly ?string $edgeLoopCount = null,
        public readonly ?string $providerRegion = null,
    ) {
    }

    /** True when the peer was a trusted proxy and its forwarded data was used. */
    public function viaProxy(): bool
    {
        return in_array($this->status, [self::STATUS_RESOLVED, self::STATUS_ALL_TRUSTED, self::STATUS_UNRESOLVED], true);
    }

    /**
     * Whether bans, lockouts, and enforcement requests may target ip.
     *
     * False when no client was resolved, for every CDN edge address (including
     * edge-compute egress), for a trusted proxy, and for a client taken from a header
     * the client could have set, because blocking it would cut off every visitor
     * routed through that address or let a visitor aim the block at someone else.
     */
    public function isEnforceable(): bool
    {
        return $this->enforceable;
    }

    /**
     * The per-event proxy fields from the witen.proxy-ranges/v2 design, omitting empty ones.
     * Values are already validated and bounded; header_spoof holds header names, never values.
     *
     * @return array<string, string|list<string>>
     */
    public function eventFields(): array
    {
        $fields = [
            'provider' => $this->provider ?? $this->knownProvider,
            'proxy_class' => $this->proxyClass,
            'edge_ip' => $this->edgeIp,
            'client_ip_resolved' => $this->proxyClass === null ? null : $this->clientIp,
            'request_id' => $this->requestId,
            'edge_location' => $this->edgeLocation,
            'edge_server' => $this->edgeServer,
            'edge_loop_count' => $this->edgeLoopCount,
            'provider_country' => $this->providerCountry,
            'provider_region' => $this->providerRegion,
            'edge_compute_tenant' => $this->tenant,
            'provider_tls_ja3' => $this->tlsJa3,
            'provider_tls_ja4' => $this->tlsJa4,
            'header_spoof' => $this->headerSpoof,
        ];
        $fields = array_filter($fields, static fn (mixed $value): bool => $value !== null && $value !== []);
        // These come from headers the provider sets (some only on certain plans); they label, never decide.
        $supplied = array_values(array_intersect(self::PROVIDER_SUPPLIED, array_keys($fields)));
        if ($supplied !== []) {
            $fields['provider_supplied'] = $supplied;
        }
        return $fields;
    }

    public function toArray(): array
    {
        return [
            'ip' => $this->ip,
            'peer' => $this->peer,
            'status' => $this->status,
            'source' => $this->source,
            'provider' => $this->provider,
            'known_provider' => $this->knownProvider,
            'header' => $this->header,
            'hops' => $this->hops,
            'enforceable' => $this->enforceable,
            'peer_scope' => $this->peerScope,
            'signals' => $this->signals,
            'client_ip' => $this->clientIp,
            'edge_ip' => $this->edgeIp,
            'proxy_class' => $this->proxyClass,
            'request_id' => $this->requestId,
            'edge_location' => $this->edgeLocation,
            'provider_country' => $this->providerCountry,
            'tenant' => $this->tenant,
            'tls_ja3' => $this->tlsJa3,
            'tls_ja4' => $this->tlsJa4,
            'header_spoof' => $this->headerSpoof,
            'edge_server' => $this->edgeServer,
            'edge_loop_count' => $this->edgeLoopCount,
            'provider_region' => $this->providerRegion,
        ];
    }
}
