<?php

declare(strict_types=1);

namespace Witen\Security;

/**
 * Resolve the visitor address from REMOTE_ADDR and forwarded headers.
 *
 * The provider header table comes from the policy's witen.proxy-ranges snapshot:
 *
 * 1. The peer is normalized (IPv4-mapped IPv6 unwrapped, interface zone dropped).
 * 2. A peer in a provider's edge ranges that carries the provider's documented
 *    edge-compute marker (CF-Worker from Cloudflare) is edge-compute egress: the actor is
 *    the tenant named by the marker, the address is the edge, and no client is resolved.
 * 3. A peer that is not a trusted proxy is the client. Forwarded headers are ignored, and
 *    the names of provider client-IP and spoof-watch headers it sent are reported in
 *    headerSpoof. A peer in a provider's client_egress ranges (for example inferred WARP
 *    egress) is labelled but still resolves to itself.
 * 4. A trusted provider edge: the provider's documented client-IP header is used only for
 *    that provider's own edge. For headers the client can also set (Fastly-Client-IP,
 *    Akamai True-Client-IP), X-Forwarded-For is walked right to left past that provider's
 *    edges and the customer's proxies first; the header is a non-enforceable fallback.
 *    Otherwise X-Forwarded-For is walked the same way.
 * 5. A customer proxy: only the operator header is read (X-Forwarded-For by default, or
 *    the RFC 7239 Forwarded chain, or X-Real-IP), walking right to left past trusted hops.
 *
 * A malformed or implausible hop ends a walk at the last trusted hop rather than skipping
 * it. An edge address is never the resolved client, and never enforceable.
 */
final class ClientIpResolver
{
    public const MAX_HEADER_BYTES = 4096, MAX_HOPS = 20, MAX_VALUE_BYTES = 256;

    /**
     * Provider client headers used when a snapshot carries no header table (witen.proxy-ranges/v1).
     * A v2 snapshot's documented rows replace these.
     */
    public const PROVIDER_HEADERS = [
        'cloudflare' => ['header' => 'HTTP_CF_CONNECTING_IP', 'name' => 'CF-Connecting-IP', 'marker' => 'HTTP_CF_RAY', 'port' => false],
        'fastly' => ['header' => 'HTTP_FASTLY_CLIENT_IP', 'name' => 'Fastly-Client-IP', 'marker' => null, 'port' => false],
        'cloudfront' => [
            'header' => 'HTTP_CLOUDFRONT_VIEWER_ADDRESS', 'name' => 'CloudFront-Viewer-Address', 'marker' => null, 'port' => true,
        ],
        'akamai' => ['header' => 'HTTP_TRUE_CLIENT_IP', 'name' => 'True-Client-IP', 'marker' => null, 'port' => false],
    ];

    /** Headers the client can also set; see PROVIDERS.md. Used only with the v1 fallback table. */
    private const SPOOFABLE_FALLBACK = ['fastly' => true, 'akamai' => true];

    /** Headers whose presence from an untrusted peer suggests a missing proxy configuration. */
    public const FORWARDING_HEADERS = [
        'HTTP_X_FORWARDED_FOR', 'HTTP_FORWARDED', 'HTTP_X_REAL_IP', 'HTTP_CF_CONNECTING_IP', 'HTTP_TRUE_CLIENT_IP',
        'HTTP_FASTLY_CLIENT_IP', 'HTTP_CLOUDFRONT_VIEWER_ADDRESS', 'HTTP_X_CLIENT_IP', 'HTTP_CLIENT_IP',
        'HTTP_X_CLUSTER_CLIENT_IP',
    ];

    /** Spoof-watch names used when a snapshot carries none (witen.proxy-ranges/v1). */
    public const DEFAULT_SPOOF_WATCH = [
        'X-Client-IP', 'X-Originating-IP', 'X-Cluster-Client-IP', 'Client-IP', 'X-Remote-Addr', 'X-Remote-IP',
        'X-Azure-ClientIP', 'X-Azure-SocketIP', 'X-Forwarded', 'X-Forwared', 'X-Host', 'X-Sucuri-ClientIP',
        'X-WF-Forwarded-For', 'X-Custom-IP-Authorization', 'True-Client-IP', 'CF-Connecting-IP', 'Fastly-Client-IP',
        'CloudFront-Viewer-Address',
    ];

    /** @var array<string, string> $_SERVER key => header name, for header_spoof */
    private array $watch = [];

    public function __construct(private readonly TrustedProxyPolicy $policy)
    {
        $ranges = $policy->ranges();
        $names = [];
        foreach ($ranges->providerIds() as $provider) {
            foreach ($this->rows($provider) as $row) {
                if ($row['role'] === 'client_ip' || $row['role'] === 'edge_compute_marker') {
                    $names[] = $row['name'];
                }
            }
        }
        foreach (array_merge($names, $ranges->spoofWatch !== [] ? $ranges->spoofWatch : self::DEFAULT_SPOOF_WATCH) as $name) {
            $this->watch[self::serverKey($name)] ??= $name;
        }
    }

    /** The $_SERVER key PHP uses for a request header. */
    public static function serverKey(string $header): string
    {
        return 'HTTP_' . strtoupper(str_replace('-', '_', $header));
    }

    /** @param array<string, mixed> $server $_SERVER or an equivalent request map. */
    public function resolve(array $server): ClientIpResult
    {
        $peer = self::peerAddress($server['REMOTE_ADDR'] ?? null);
        if ($peer === null) {
            return new ClientIpResult(null, null, ClientIpResult::STATUS_INVALID_PEER, ClientIpResult::SOURCE_PEER);
        }
        $packedPeer = (string) inet_pton($peer);
        $known = $this->policy->providerOfPacked($packedPeer);
        $scope = self::scope($packedPeer);
        $labels = $known === null ? [] : $this->labels($known, $server);

        $tenant = $known === null ? false : $this->edgeCompute($known, $server);
        if ($tenant !== false) {
            return new ClientIpResult(
                $peer, $peer, ClientIpResult::STATUS_EDGE_COMPUTE, ClientIpResult::SOURCE_PEER,
                $this->policy->enabledProviderOfPacked($packedPeer), $known, null, 0, false, $scope, [],
                null, $peer, ClientIpResult::CLASS_EDGE_COMPUTE_EGRESS, ...$labels, tenant: $tenant,
            );
        }

        if (!$this->policy->trustsPacked($packedPeer)) {
            $signals = [];
            $egress = null;
            $spoof = [];
            $unlistedProxy = false;
            if ($known !== null) {
                $signals[] = ClientIpResult::SIGNAL_CDN_PEER_UNTRUSTED;
            } else {
                if (self::hasForwardingHeader($server)) {
                    $signals[] = ClientIpResult::SIGNAL_FORWARDED_FROM_UNTRUSTED;
                    // A private-network peer that forwards is almost always the site's own reverse
                    // proxy the operator has not listed yet. Banning it would lock out everyone
                    // behind it, so it is recorded but never enforced until it is listed.
                    $unlistedProxy = $scope === 'private';
                }
                $spoof = $this->spoofedHeaders($server);
                $egress = $this->policy->clientEgressOfPacked($packedPeer);
            }
            return new ClientIpResult(
                $peer, $peer, ClientIpResult::STATUS_DIRECT, ClientIpResult::SOURCE_PEER, null, $known ?? $egress, null, 0,
                $known === null && !$unlistedProxy && TrustedProxyPolicy::scopeOfPacked($packedPeer) !== 'unroutable', $scope, $signals,
                $known === null ? $peer : null,
                $known === null ? null : $peer,
                $known !== null ? ClientIpResult::CLASS_CDN_EDGE : ($egress !== null ? ClientIpResult::CLASS_CLIENT_EGRESS : null),
                ...$labels, headerSpoof: $spoof,
            );
        }

        $provider = $this->policy->enabledProviderOfPacked($packedPeer);
        $context = ['peer' => $peer, 'provider' => $provider, 'known' => $known, 'scope' => $scope, 'labels' => $labels];
        if ($provider === null) {
            return $this->operatorProxy($server, $context);
        }

        $fallback = null;
        // Documented client rows in table order; the first usable visitor address wins. A row the
        // visitor can also set is only a fallback when X-Forwarded-For yields nothing.
        foreach ($this->policy->providerHeadersEnabled() ? $this->clientRows($provider, $server) : [] as $row) {
            $client = self::headerAddress($server[self::serverKey($row['name'])] ?? null, $row['parse'] === 'ip_port');
            if ($client === null || !$this->plausible($client)) {
                continue;
            }
            if (!$row['client_spoofable']) {
                return $this->result($client, ClientIpResult::STATUS_RESOLVED, ClientIpResult::SOURCE_PROVIDER_HEADER, $row['name'], 1, $context);
            }
            $fallback ??= [$client, $row['name']];
        }

        [$client, $status, $hops] = $this->walk(self::chain($server['HTTP_X_FORWARDED_FOR'] ?? null), $peer, $provider);
        if ($status !== ClientIpResult::STATUS_RESOLVED && $fallback !== null) {
            return $this->result($fallback[0], ClientIpResult::STATUS_RESOLVED, ClientIpResult::SOURCE_PROVIDER_HEADER, $fallback[1], 1,
                $context, true);
        }
        $fromChain = $status !== ClientIpResult::STATUS_UNRESOLVED || $hops > 1;
        return $this->result($client, $status, $fromChain ? ClientIpResult::SOURCE_FORWARDED_FOR : ClientIpResult::SOURCE_PEER,
            $fromChain ? 'X-Forwarded-For' : null, $hops, $context);
    }

    /** A customer proxy: read only the header the operator said its proxies write. */
    private function operatorProxy(array $server, array $context): ClientIpResult
    {
        $peer = $context['peer'];
        switch ($this->policy->operatorHeader()) {
            case TrustedProxyPolicy::OPERATOR_X_REAL_IP:
                $client = self::headerAddress($server['HTTP_X_REAL_IP'] ?? null, false);
                if ($client !== null && $this->plausible($client)) {
                    $trusted = $this->policy->trustsPacked((string) inet_pton($client));
                    return $this->result($client, $trusted ? ClientIpResult::STATUS_ALL_TRUSTED : ClientIpResult::STATUS_RESOLVED,
                        ClientIpResult::SOURCE_REAL_IP, 'X-Real-IP', $trusted ? 2 : 1, $context);
                }
                return $this->result($peer, ClientIpResult::STATUS_UNRESOLVED, ClientIpResult::SOURCE_PEER, null, 1, $context);
            case TrustedProxyPolicy::OPERATOR_FORWARDED:
                [$client, $status, $hops] = $this->walk(self::forwardedChain($server['HTTP_FORWARDED'] ?? null), $peer, null);
                $source = ClientIpResult::SOURCE_FORWARDED;
                $name = 'Forwarded';
                break;
            default:
                [$client, $status, $hops] = $this->walk(self::chain($server['HTTP_X_FORWARDED_FOR'] ?? null), $peer, null);
                $source = ClientIpResult::SOURCE_FORWARDED_FOR;
                $name = 'X-Forwarded-For';
        }
        $fromChain = $status !== ClientIpResult::STATUS_UNRESOLVED || $hops > 1;
        return $this->result($client, $status, $fromChain ? $source : ClientIpResult::SOURCE_PEER, $fromChain ? $name : null, $hops, $context);
    }

    /**
     * Walk parsed hops right to left. With $provider set, only that provider's edges and customer
     * proxies are skipped; with null, any trusted hop is.
     *
     * @param array{0: list<?string>, 1: bool} $chain hop addresses (null for malformed) and whether the header was truncated
     * @return array{0: string, 1: string, 2: int} client, status, trusted hops including the peer
     */
    private function walk(array $chain, string $peer, ?string $provider): array
    {
        [$elements, $truncated] = $chain;
        $current = $peer;
        $hops = 1;
        if ($elements === [] && !$truncated) {
            return [$current, ClientIpResult::STATUS_UNRESOLVED, $hops];
        }
        for ($index = count($elements) - 1, $examined = 0; $index >= 0; $index--, $examined++) {
            if ($examined === self::MAX_HOPS) {
                return [$current, ClientIpResult::STATUS_UNRESOLVED, $hops];
            }
            $address = $elements[$index];
            if ($address === null) {
                return [$current, ClientIpResult::STATUS_UNRESOLVED, $hops];
            }
            if ($this->skippable((string) inet_pton($address), $provider)) {
                $current = $address;
                $hops++;
                continue;
            }
            if (!$this->plausible($address)) {
                return [$current, ClientIpResult::STATUS_UNRESOLVED, $hops];
            }
            return [$address, ClientIpResult::STATUS_RESOLVED, $hops];
        }
        return [$current, $truncated || $hops === 1 ? ClientIpResult::STATUS_UNRESOLVED : ClientIpResult::STATUS_ALL_TRUSTED, $hops];
    }

    private function skippable(string $packed, ?string $provider): bool
    {
        if ($provider === null) {
            return $this->policy->trustsPacked($packed);
        }
        return $this->policy->isOperatorProxyPacked($packed) || $this->policy->enabledProviderOfPacked($packed) === $provider;
    }

    private function result(
        string $client,
        string $status,
        string $source,
        ?string $header,
        int $hops,
        array $context,
        bool $spoofable = false,
    ): ClientIpResult {
        $packed = (string) inet_pton($client);
        $isClient = $status === ClientIpResult::STATUS_RESOLVED
            && !$this->policy->trustsPacked($packed)
            && $this->policy->providerOfPacked($packed) === null;
        $signals = $status === ClientIpResult::STATUS_UNRESOLVED ? [ClientIpResult::SIGNAL_TRUSTED_WITHOUT_CLIENT] : [];
        if ($spoofable) {
            $signals[] = ClientIpResult::SIGNAL_SPOOFABLE_CLIENT_HEADER;
        }
        return new ClientIpResult(
            $client,
            $context['peer'],
            $status,
            $source,
            $context['provider'],
            $context['known'],
            $header,
            $hops,
            $isClient && !$spoofable,
            $context['scope'],
            $signals,
            $isClient ? $client : null,
            $context['provider'] !== null ? $context['peer'] : null,
            $context['provider'] !== null ? ClientIpResult::CLASS_CDN_EDGE : ClientIpResult::CLASS_OPERATOR_PROXY,
            ...$context['labels'],
        );
    }

    /**
     * Header rows for a provider: the snapshot's table, or the v1 fallback when it has none.
     *
     * @return list<array{role: string, name: string, basis: string, parse: string, client_spoofable: bool, requires: ?string}>
     */
    private function rows(string $provider): array
    {
        $entry = $this->policy->ranges()->providers[$provider] ?? [];
        if (isset($entry['headers'])) {
            return $entry['headers'];
        }
        $binding = self::PROVIDER_HEADERS[$provider] ?? null;
        if ($binding === null) {
            return [];
        }
        $rows = [[
            'role' => 'client_ip', 'name' => $binding['name'], 'basis' => 'documented', 'parse' => $binding['port'] ? 'ip_port' : 'ip', 'label_only' => false,
            'client_spoofable' => isset(self::SPOOFABLE_FALLBACK[$provider]), 'requires' => $binding['marker'] === null ? null : 'CF-Ray',
        ]];
        if ($provider === 'cloudflare') {
            $rows[] = ['role' => 'edge_compute_marker', 'name' => 'CF-Worker', 'basis' => 'documented', 'parse' => 'hostname', 'label_only' => false,
                'client_spoofable' => false, 'requires' => null];
        }
        return $rows;
    }

    /** The provider's documented, trust-capable client-IP rows whose required companion header is present. */
    private function clientRows(string $provider, array $server): array
    {
        $rows = [];
        foreach ($this->rows($provider) as $row) {
            if (
                $row['role'] === 'client_ip'
                && $row['basis'] === 'documented'
                && !($row['label_only'] ?? false)
                && ($row['requires'] === null || self::present($server[self::serverKey($row['requires'])] ?? null))
            ) {
                $rows[] = $row;
            }
        }
        return $rows;
    }

    /** False when no documented edge-compute marker is present; otherwise the tenant, or null when it is unreadable. */
    private function edgeCompute(string $provider, array $server): string|false|null
    {
        foreach ($this->rows($provider) as $row) {
            if ($row['role'] !== 'edge_compute_marker' || $row['basis'] !== 'documented' || ($row['label_only'] ?? false)) {
                continue;
            }
            $value = $server[self::serverKey($row['name'])] ?? null;
            if ($row['parse'] === 'cdn_loop_fastly_without_fastly_ff') {
                // Fastly Compute: CDN-Loop names Fastly and no Fastly-FF (VCL delivery) header is present.
                if (self::fastlyLoop($value) && !self::present($server['HTTP_FASTLY_FF'] ?? null)) {
                    return null;
                }
                continue;
            }
            if (self::present($value)) {
                $tenant = self::parseValue($value, $row['parse']);
                // The site's own Worker in front of its origin is its edge, not someone else's egress.
                return $this->policy->isOwnWorkerZone($tenant) ? false : $tenant;
            }
        }
        return false;
    }

    /**
     * Label fields from a peer inside the provider's edge ranges. Inferred rows may label.
     *
     * @return array<string, ?string> requestId, edgeLocation, providerCountry, tlsJa3, tlsJa4, edgeServer, edgeLoopCount, providerRegion
     */
    private function labels(string $provider, array $server): array
    {
        $roles = ['request_id' => 'requestId', 'edge_location' => 'edgeLocation', 'geo_country' => 'providerCountry',
            'tls_ja3' => 'tlsJa3', 'tls_ja4' => 'tlsJa4', 'edge_server' => 'edgeServer', 'loop_count' => 'edgeLoopCount',
            'geo_region' => 'providerRegion'];
        $labels = array_fill_keys(array_values($roles), null);
        foreach ($this->rows($provider) as $row) {
            $field = $roles[$row['role']] ?? null;
            if ($field !== null && $labels[$field] === null) {
                $labels[$field] = self::parseValue($server[self::serverKey($row['name'])] ?? null, $row['parse']);
            }
        }
        return $labels;
    }

    /** @return list<string> Watched header names present in the request, sorted case-insensitively. */
    private function spoofedHeaders(array $server): array
    {
        $present = [];
        foreach ($this->watch as $key => $name) {
            if (self::present($server[$key] ?? null)) {
                $present[strtolower($name)] = $name;
            }
        }
        ksort($present, SORT_STRING);
        return array_values($present);
    }

    private static function fastlyLoop(mixed $value): bool
    {
        if (!is_string($value) || strlen($value) > self::MAX_VALUE_BYTES) {
            return false;
        }
        foreach (explode(',', $value) as $entry) {
            if (strtolower(trim(explode(';', $entry, 2)[0], " \t")) === 'fastly') {
                return true;
            }
        }
        return false;
    }

    /** Parse a label or marker value by rule; anything unexpected yields null. */
    private static function parseValue(mixed $value, string $parse): ?string
    {
        if (!is_string($value) || strlen($value) > self::MAX_VALUE_BYTES) {
            return null;
        }
        $value = trim($value, " \t");
        if ($parse === 'fastly_ff') {
            // {hash}!{dc}!{server}, one per Fastly hop; the first hop is nearest the visitor.
            $parts = explode('!', trim(explode(',', $value, 2)[0], " \t"));
            $value = count($parts) === 3 ? $parts[1] : '';
            $parse = 'token';
        } elseif ($parse === 'akamai_edgescape') {
            $country = '';
            foreach (explode(',', $value) as $pair) {
                [$key, $item] = array_pad(explode('=', $pair, 2), 2, '');
                if (strtolower(trim($key)) === 'country_code') {
                    $country = trim($item);
                    break;
                }
            }
            $value = $country;
            $parse = 'country';
        }
        $patterns = [
            'token' => '/^[A-Za-z0-9._:=+\/-]{1,128}$/D',
            'cf_ray' => '/^[0-9A-Fa-f]{8,32}(?:-[A-Za-z]{3})?$/D',
            'cf_ray_suffix_iata' => '/^[0-9A-Fa-f]{8,32}-([A-Za-z]{3})$/D',
            'country' => '/^[A-Za-z][A-Za-z0-9]$/D',
            'ja3' => '/^[0-9A-Fa-f]{32}$/D',
            'ja4' => '/^[A-Za-z0-9]{10}_[0-9A-Fa-f]{12}_[0-9A-Fa-f]{12}$/D',
            'region' => '/^[A-Za-z0-9-]{1,8}$/D',
            'integer' => '/^\d{1,3}$/D',
            'hostname' => '/^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/D',
        ];
        if (!isset($patterns[$parse]) || !preg_match($patterns[$parse], $value, $match)) {
            return null;
        }
        return match ($parse) {
            'cf_ray_suffix_iata' => strtoupper($match[1]),
            'country', 'region' => strtoupper($value),
            'integer' => (string) (int) $value,
            'ja3', 'ja4', 'hostname' => strtolower($value),
            default => $value,
        };
    }

    /** Unroutable addresses never come from a header; private ones only when the customer runs private proxies. */
    private function plausible(string $address): bool
    {
        $scope = TrustedProxyPolicy::scopeOfPacked((string) inet_pton($address));
        return $scope === null || ($scope === 'private' && $this->policy->allowsPrivateClients());
    }

    private static function peerAddress(mixed $value): ?string
    {
        if (!is_string($value) || $value === '' || strlen($value) > 64) {
            return null;
        }
        // A link-local peer may carry an interface zone from the socket layer.
        if (preg_match('/^([0-9A-Fa-f:]+)%[A-Za-z0-9_.-]{1,32}$/D', $value, $match)) {
            $value = $match[1];
        }
        return NetworkAddress::canonical($value);
    }

    /**
     * Split X-Forwarded-For into hop addresses. An oversized header keeps its right end, where the
     * hops nearest the origin are, and drops the partial element the cut leaves.
     *
     * @return array{0: list<?string>, 1: bool}
     */
    private static function chain(mixed $header): array
    {
        if (!is_string($header) || $header === '') {
            return [[], false];
        }
        [$header, $truncated] = self::bound($header);
        $elements = $header === '' ? [] : explode(',', $header);
        return [array_map(self::forwardedAddress(...), $elements), $truncated];
    }

    /**
     * Split an RFC 7239 Forwarded header into the for= node of each element. Quoted strings may hold
     * commas and semicolons. unknown, obfuscated (_name), missing, or repeated for= nodes are malformed.
     *
     * @return array{0: list<?string>, 1: bool}
     */
    private static function forwardedChain(mixed $header): array
    {
        if (!is_string($header) || $header === '') {
            return [[], false];
        }
        [$header, $truncated] = self::bound($header);
        if ($header === '') {
            return [[], $truncated];
        }
        if (preg_match('/[\x00-\x08\x0a-\x1f\x7f]/', $header)) {
            return [[null], $truncated];
        }
        $elements = [];
        $pairs = [];
        $pair = '';
        $quoted = false;
        $length = strlen($header);
        for ($i = 0; $i <= $length; $i++) {
            $char = $i < $length ? $header[$i] : ',';
            if ($quoted) {
                if ($char === '\\' && $i + 1 < $length) {
                    $pair .= $char . $header[++$i];
                    continue;
                }
                $quoted = $char !== '"';
                $pair .= $char;
                continue;
            }
            if ($char === '"') {
                $quoted = true;
                $pair .= $char;
            } elseif ($char === ';' || $char === ',') {
                $pairs[] = $pair;
                $pair = '';
                if ($char === ',') {
                    $elements[] = self::forwardedNode($pairs);
                    $pairs = [];
                }
            } else {
                $pair .= $char;
            }
        }
        if ($quoted) {
            // An unterminated quote swallowed the end of the header: the rightmost hop is unreadable.
            $elements[] = null;
        }
        return [$elements, $truncated];
    }

    /** @param list<string> $pairs */
    private static function forwardedNode(array $pairs): ?string
    {
        $node = null;
        foreach ($pairs as $pair) {
            $pair = trim($pair, " \t");
            if ($pair === '') {
                continue;
            }
            $equals = strpos($pair, '=');
            if ($equals === false) {
                return null;
            }
            if (strtolower(trim(substr($pair, 0, $equals), " \t")) !== 'for') {
                continue;
            }
            if ($node !== null) {
                return null;
            }
            $value = trim(substr($pair, $equals + 1), " \t");
            if (strlen($value) >= 2 && $value[0] === '"' && $value[strlen($value) - 1] === '"') {
                $value = preg_replace('/\\\\(.)/s', '$1', substr($value, 1, -1)) ?? '';
            } elseif (str_contains($value, '"')) {
                return null;
            }
            $node = $value;
        }
        if ($node === null || strtolower($node) === 'unknown' || str_starts_with($node, '_')) {
            return null;
        }
        // RFC 7239 requires brackets around IPv6 nodes; a bare IPv6 address is malformed.
        if (str_contains($node, ':') && !str_starts_with($node, '[') && !preg_match('/^\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}$/D', $node)) {
            return null;
        }
        return self::forwardedAddress($node);
    }

    /** @return array{0: string, 1: bool} */
    private static function bound(string $header): array
    {
        if (strlen($header) <= self::MAX_HEADER_BYTES) {
            return [$header, false];
        }
        // The client sits at the right end; only padding to its left is cut.
        $header = substr($header, -self::MAX_HEADER_BYTES);
        $comma = strpos($header, ',');
        return [$comma === false ? '' : substr($header, $comma + 1), true];
    }

    /** One X-Forwarded-For element: an address, [IPv6], [IPv6]:port, or IPv4:port. */
    private static function forwardedAddress(string $element): ?string
    {
        $element = trim($element, " \t");
        if ($element === '' || strlen($element) > 64 || preg_match('/[^0-9A-Fa-f:.\[\]]/', $element)) {
            return null;
        }
        if (preg_match('/^\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?$/D', $element, $match)) {
            if (!str_contains($match[1], ':') || (isset($match[2]) && (int) $match[2] > 65535)) {
                return null;
            }
            $element = $match[1];
        } elseif (preg_match('/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/D', $element, $match)) {
            if ((int) $match[2] > 65535) {
                return null;
            }
            $element = $match[1];
        }
        return NetworkAddress::canonical($element);
    }

    /** A single address, or address:port when the provider appends a port. */
    private static function headerAddress(mixed $value, bool $port): ?string
    {
        if (!is_string($value) || $value === '' || strlen($value) > 64 || preg_match('/[^0-9A-Fa-f:.]/', $value)) {
            return null;
        }
        if ($port) {
            $separator = strrpos($value, ':');
            $digits = $separator === false ? '' : substr($value, $separator + 1);
            if ($separator === false || !preg_match('/^\d{1,5}$/D', $digits) || (int) $digits > 65535) {
                return null;
            }
            $value = substr($value, 0, $separator);
        }
        return NetworkAddress::canonical($value);
    }

    private static function scope(string $packed): string
    {
        if (NetworkAddress::isLoopbackOrUnspecified((string) inet_ntop($packed))) {
            return 'loopback';
        }
        return TrustedProxyPolicy::scopeOfPacked($packed) ?? 'public';
    }

    private static function hasForwardingHeader(array $server): bool
    {
        foreach (self::FORWARDING_HEADERS as $name) {
            if (self::present($server[$name] ?? null)) {
                return true;
            }
        }
        return false;
    }

    private static function present(mixed $value): bool
    {
        return is_string($value) && trim($value) !== '';
    }
}
