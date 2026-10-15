<?php

declare(strict_types=1);

namespace Witen\Security;

/**
 * CDN and proxy edge ranges: a bundled snapshot plus an optional signed, fresher copy.
 *
 * Signed documents use the witen.proxy-ranges/v1 or /v2 envelope:
 * {"signed":{"format":1,"schema":"witen.proxy-ranges/v2","key_id":"<16 hex>","version":"<64 hex>",
 * "issued_at":int,"expires_at":int,"sha256":"<payload sha256>"},"payload":"<base64 JSON>","signature":"<base64>"}
 * The Ed25519 signature covers the canonical signed JSON, a newline, and the decoded payload.
 *
 * v2 payloads add, per provider, range sets with a class and basis, the provider's header
 * table, documentation links, and proxy-hop TLS fingerprints, plus global generic headers
 * and spoof-watch names. A v2 provider's ipv4/ipv6 lists stay its edge ranges, so the
 * v1 reading of a v2 payload is unchanged. Unknown fields, header roles, parse rules,
 * and range classes are ignored rather than trusted.
 *
 * Lookups never return an empty set. An expired signed copy is still used and reported
 * as stale; an invalid, missing, or older one falls back to the bundled snapshot. A
 * signed copy that halves any provider's edge coverage in either address family, against
 * the bundled snapshot or the installed copy, is refused.
 */
final class ProxyRangeCatalog
{
    public const SCHEMA = 'witen.proxy-ranges/v1', SCHEMA_V2 = 'witen.proxy-ranges/v2';
    public const SCHEMAS = [self::SCHEMA, self::SCHEMA_V2];
    public const KINDS = ['cdn_edge', 'reverse_proxy'];
    /** v2 adds providers that only publish client egress, such as a privacy relay. */
    public const KINDS_V2 = ['cdn_edge', 'reverse_proxy', 'client_egress'];
    public const RANGE_CLASSES = ['cdn_edge', 'client_egress'];
    public const BASES = ['documented', 'inferred'];
    /** Header roles and the parse rules each accepts; the first is the default. */
    public const HEADER_ROLES = [
        'client_ip' => ['ip', 'ip_port'],
        'request_id' => ['token', 'cf_ray'],
        'edge_location' => ['token', 'cf_ray_suffix_iata', 'fastly_ff'],
        'edge_server' => ['token'],
        'loop_count' => ['integer'],
        'geo_country' => ['country', 'akamai_edgescape'],
        'geo_region' => ['region'],
        'tls_ja3' => ['ja3'],
        'tls_ja4' => ['ja4'],
        'edge_compute_marker' => ['presence', 'hostname', 'cdn_loop_fastly_without_fastly_ff'],
    ];
    /** Roles that change trust or attribution. A row of one of these with a parse rule this release lacks keeps the bundled rows. */
    public const CRITICAL_ROLES = ['client_ip', 'edge_compute_marker'];
    /** The only row trust value that may decide a client or edge-compute egress; anything else labels at most. */
    /**
     * Ed25519 public key (base64) of the Witen collector's catalog signer, for
     * verifying documents from GET /api/v1/proxy-ranges. key_id 31ed2cb44fc9901f.
     */
    public const COLLECTOR_PUBLIC_KEY_PATH = __DIR__ . '/data/proxy-ranges-collector.pub';
    public const COLLECTOR_KEY_ID = '31ed2cb44fc9901f';

    public const ROW_TRUST = 'provider_edge_peer';
    public const GENERIC_HEADERS = ['Forwarded', 'X-Forwarded-For', 'X-Real-IP'];
    public const XFF_MODES = ['append', 'single', 'none'];
    public const JA4_PATTERN = '/^[a-z0-9]{10}_[0-9a-f]{12}_[0-9a-f]{12}$/D';
    private const MAX_DOCUMENT = 1048576, MAX_PROVIDERS = 32, MAX_PROVIDER_NETWORKS = 10000, MAX_NETWORKS = 20000;
    private const MAX_ROWS = 64, MAX_LINKS = 16, MAX_TEXT = 512;
    /** Largest prefix_count a by-reference (inline: false) provider or set may declare. */
    public const MAX_REFERENCED_PREFIXES = 10000000;
    private const MAX_LIFETIME = 2592000, MAX_CLOCK_SKEW = 86400;
    /** Shortest accepted prefix, keyed by packed address length. */
    private const MIN_PREFIX = [4 => 8, 16 => 24];

    /** @var array<string, ProxyRangeSnapshot> */
    private static array $bundled = [];
    private readonly string $bundledPath;

    public function __construct(
        private readonly ?string $path = null,
        private readonly ?string $publicKeyPath = null,
        ?string $bundledPath = null,
    ) {
        $this->bundledPath = $bundledPath ?? __DIR__ . '/data/proxy-ranges.json';
    }

    /** The snapshot shipped with this SDK release. */
    public function bundled(): ProxyRangeSnapshot
    {
        if (isset(self::$bundled[$this->bundledPath])) {
            return self::$bundled[$this->bundledPath];
        }
        try {
            $data = json_decode((string) @file_get_contents($this->bundledPath), true, 16, JSON_THROW_ON_ERROR);
            if (!is_array($data) || !is_int($data['generated_at'] ?? null) || $data['generated_at'] < 1) {
                throw new \InvalidArgumentException('Bundled proxy ranges are undated.');
            }
            $document = self::validateDocumentPayload($data);
            $snapshot = new ProxyRangeSnapshot(
                $document['providers'],
                ProxyRangeSnapshot::STATUS_BUNDLED,
                $data['generated_at'],
                null,
                null,
                $document['spoof_watch'],
                $document['generic_headers'],
                $document['schema'],
            );
        } catch (\Throwable $error) {
            throw new \LogicException('The bundled proxy range snapshot is damaged; reinstall the SDK.', 0, $error);
        }
        return self::$bundled[$this->bundledPath] = $snapshot;
    }

    /** Ranges for request handling, from the installed file when it is usable. */
    public function load(?int $now = null): ProxyRangeSnapshot
    {
        return $this->loadDocument($this->installedDocument(), $now);
    }

    /** Ranges from a document kept in platform-native storage. Never throws for bad documents. */
    public function loadDocument(?string $document, ?int $now = null): ProxyRangeSnapshot
    {
        $now ??= time();
        $bundled = $this->bundled();
        if ($document === null || $document === '') {
            return $bundled;
        }
        try {
            return $this->merge($this->verify($document, $now, true), $bundled, $now);
        } catch (\Throwable) {
            return $bundled;
        }
    }

    /** Validate a signed document without storing it, for platforms with native persistence. */
    public function validateDocument(string $document, ?int $now = null): ProxyRangeSnapshot
    {
        $now ??= time();
        return $this->merge($this->verify($document, $now, false), $this->bundled(), $now);
    }

    /** Verify and atomically install a signed document, refusing rollbacks. */
    public function install(string $document, ?int $now = null): ProxyRangeSnapshot
    {
        if ($this->path === null) {
            throw new \LogicException('No proxy range path configured.');
        }
        $now ??= time();
        $verified = $this->verify($document, $now, false);
        $directory = dirname($this->path);
        if (!is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) {
            throw new \RuntimeException('Cannot create proxy range directory.');
        }
        // Serialize the rollback check with the write so racing installs cannot reorder.
        $lock = @fopen($this->path . '.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX)) {
            throw new \RuntimeException('Cannot lock proxy ranges.');
        }
        try {
            $installed = $this->installedVerified($now);
            $current = $installed['signed'] ?? null;
            if ($installed !== null) {
                self::refuseShrink($verified['providers'], $installed['providers']);
            }
            $this->merge($verified, $this->bundled(), $now);
            if ($current !== null) {
                if ($verified['signed']['issued_at'] < $current['issued_at']) {
                    throw new \InvalidArgumentException('Proxy range rollback rejected.');
                }
                if (
                    $verified['signed']['issued_at'] === $current['issued_at']
                    && !hash_equals($current['version'], $verified['signed']['version'])
                ) {
                    throw new \InvalidArgumentException('Proxy range version conflict.');
                }
            }
            $this->write($document, $directory);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
        return $this->merge($verified, $this->bundled(), $now);
    }

    /**
     * Fetch from a source and install the result. Failures keep the last good copy.
     *
     * @return array{status: 'installed'|'unchanged'|'failed', error: ?string, snapshot: ProxyRangeSnapshot}
     */
    public function refresh(ProxyRangeSource $source, ?int $now = null): array
    {
        $now ??= time();
        $status = 'unchanged';
        $error = null;
        try {
            $document = $source->fetch($this->installedManifest($now)['version'] ?? null);
            if ($document !== null) {
                $this->install($document, $now);
                $status = 'installed';
            }
        } catch (\Throwable $failure) {
            $status = 'failed';
            $error = substr($failure->getMessage(), 0, 200);
        }
        return ['status' => $status, 'error' => $error, 'snapshot' => $this->load($now)];
    }

    /**
     * Validate a witen.proxy-ranges/v1 or /v2 payload and return normalized providers.
     *
     * A v1 provider normalizes to {name, kind, ipv4, ipv6}. A v2 provider adds docs,
     * range_sets, headers, xff, and proxy_hop_ja4; its ipv4/ipv6 hold every edge range.
     *
     * @return array<string, array<string, mixed>>
     */
    public static function validatePayload(array $payload): array
    {
        return self::validateDocumentPayload($payload)['providers'];
    }

    /**
     * Validate a payload and return providers plus the v2 global tables.
     *
     * @return array{schema: string, providers: array<string, array<string, mixed>>, spoof_watch: list<string>,
     *     generic_headers: list<array{role: string, name: string, parse: ?string, trust: string}>}
     */
    public static function validateDocumentPayload(array $payload): array
    {
        $schema = $payload['schema'] ?? null;
        $providers = $payload['providers'] ?? null;
        if (
            !in_array($schema, self::SCHEMAS, true)
            || !is_array($providers)
            || !array_is_list($providers)
            || $providers === []
            || count($providers) > self::MAX_PROVIDERS
        ) {
            throw new \InvalidArgumentException('Proxy range payload invalid.');
        }
        $v2 = $schema === self::SCHEMA_V2;
        $result = [];
        $total = 0;
        foreach ($providers as $provider) {
            $id = is_array($provider) ? ($provider['id'] ?? null) : null;
            if (
                !is_string($id)
                || !preg_match('/^[a-z][a-z0-9_-]{1,31}$/D', $id)
                || isset($result[$id])
                || !in_array($provider['kind'] ?? null, $v2 ? self::KINDS_V2 : self::KINDS, true)
                || !is_array($provider['ipv4'] ?? null)
                || !is_array($provider['ipv6'] ?? null)
                || (isset($provider['name']) && (!is_string($provider['name']) || strlen($provider['name']) > 64))
            ) {
                throw new \InvalidArgumentException('Proxy range provider invalid.');
            }
            $families = [];
            foreach (['ipv4' => 4, 'ipv6' => 16] as $family => $length) {
                $families[$family] = self::validateNetworks($provider[$family], $length);
            }
            $entry = [
                'name' => $provider['name'] ?? $id,
                'kind' => $provider['kind'],
                'ipv4' => $families['ipv4'],
                'ipv6' => $families['ipv6'],
            ];
            $egress = 0;
            if ($v2) {
                $entry = self::validateProviderV2($provider, $entry);
                foreach ($entry['range_sets'] as $set) {
                    if ($set['class'] === 'client_egress') {
                        $egress += count($set['ipv4']) + count($set['ipv6']);
                    }
                }
            }
            $count = count($entry['ipv4']) + count($entry['ipv6']);
            $total += $count + $egress;
            if (
                ($count === 0 && !($v2 && (($entry['kind'] === 'client_egress' && $egress > 0) || $entry['by_reference'])))
                || $count > self::MAX_PROVIDER_NETWORKS
                || $total > self::MAX_NETWORKS
            ) {
                throw new \InvalidArgumentException('Proxy range provider size invalid.');
            }
            $result[$id] = $entry;
        }
        return [
            'schema' => $schema,
            'providers' => $result,
            'spoof_watch' => $v2 ? self::validateSpoofWatch($payload['spoof_watch'] ?? []) : [],
            'generic_headers' => $v2 ? self::validateGenericHeaders($payload['generic_headers'] ?? []) : [],
        ];
    }

    /** @param array<string, mixed> $entry */
    private static function validateProviderV2(array $provider, array $entry): array
    {
        $docs = self::validateLinks($provider['docs'] ?? []);
        $sets = [];
        $edge = array_fill_keys(array_merge($entry['ipv4'], $entry['ipv6']), true);
        $byReference = self::referencedCount($provider) !== null;
        $rawSets = $provider['range_sets'] ?? [];
        if (!is_array($rawSets) || !array_is_list($rawSets) || count($rawSets) > self::MAX_LINKS) {
            throw new \InvalidArgumentException('Proxy range sets invalid.');
        }
        foreach ($rawSets as $set) {
            if (!is_array($set) || !is_string($set['class'] ?? null) || !is_array($set['ipv4'] ?? null) || !is_array($set['ipv6'] ?? null)) {
                throw new \InvalidArgumentException('Proxy range set invalid.');
            }
            if (!in_array($set['class'], self::RANGE_CLASSES, true)) {
                continue; // A class this release does not know is never trusted.
            }
            $basis = self::validateBasis($set, $docs !== [] || self::validateSources($set['sources'] ?? []) !== []
                || self::validateLinks(isset($set['doc']) ? [$set['doc']] : []) !== []);
            $normalized = [
                'class' => $set['class'],
                'basis' => $basis,
                'ipv4' => self::validateNetworks($set['ipv4'], 4),
                'ipv6' => self::validateNetworks($set['ipv6'], 16),
            ];
            $referenced = self::referencedCount($set);
            if ($referenced !== null) {
                // Too large to embed: a label-only set; no ranges are loaded from it.
                $normalized += ['inline' => false, 'prefix_count' => $referenced];
                $byReference = true;
            }
            if ($set['class'] === 'cdn_edge') {
                foreach (['ipv4', 'ipv6'] as $family) {
                    foreach ($normalized[$family] as $network) {
                        if (!isset($edge[$network])) {
                            $edge[$network] = true;
                            $entry[$family][] = $network;
                        }
                    }
                }
            }
            $sets[] = $normalized;
        }
        $rows = $provider['headers'] ?? [];
        if (!is_array($rows) || !array_is_list($rows) || count($rows) > self::MAX_ROWS) {
            throw new \InvalidArgumentException('Proxy range header table invalid.');
        }
        $headers = [];
        $unparsed = [];
        foreach ($rows as $row) {
            if (!is_array($row) || !is_string($row['role'] ?? null) || !self::isFieldName($row['name'] ?? null)) {
                throw new \InvalidArgumentException('Proxy range header row invalid.');
            }
            $basis = self::validateBasis($row, $docs !== [] || self::validateLinks(isset($row['doc']) ? [$row['doc']] : []) !== []);
            if (
                (isset($row['client_spoofable']) && !is_bool($row['client_spoofable']))
                || (isset($row['requires']) && !self::isFieldName($row['requires']))
                || (isset($row['parse']) && !is_string($row['parse']))
                || (isset($row['trust']) && !is_string($row['trust']))
            ) {
                throw new \InvalidArgumentException('Proxy range header row invalid.');
            }
            $parses = self::HEADER_ROLES[$row['role']] ?? [];
            $parse = $row['parse'] ?? ($parses[0] ?? '');
            if (!in_array($parse, $parses, true)) {
                // Unknown roles and parse rules are ignored, never guessed. For a role that decides
                // trust or attribution, remember it so the bundled rows for that role survive a merge.
                if (in_array($row['role'], self::CRITICAL_ROLES, true)) {
                    $unparsed[$row['role']] = true;
                }
                continue;
            }
            $headers[] = [
                'role' => $row['role'],
                'name' => $row['name'],
                'basis' => $basis,
                'parse' => $parse,
                'client_spoofable' => $row['client_spoofable'] ?? false,
                'requires' => $row['requires'] ?? null,
                'label_only' => isset($row['trust']) && $row['trust'] !== self::ROW_TRUST,
            ];
        }
        $xff = $provider['xff']['mode'] ?? null;
        if ($xff !== null && !in_array($xff, self::XFF_MODES, true)) {
            throw new \InvalidArgumentException('Proxy range forwarding mode invalid.');
        }
        $hops = $provider['proxy_hop_ja4'] ?? [];
        if (!is_array($hops) || !array_is_list($hops) || count($hops) > self::MAX_ROWS) {
            throw new \InvalidArgumentException('Proxy hop fingerprints invalid.');
        }
        $fingerprints = [];
        foreach ($hops as $hop) {
            $ja4 = is_array($hop) ? ($hop['ja4'] ?? null) : null;
            if (!is_string($ja4) || !preg_match(self::JA4_PATTERN, $ja4)) {
                throw new \InvalidArgumentException('Proxy hop fingerprint invalid.');
            }
            self::validateBasis($hop, true);
            $fingerprints[$ja4] = true;
        }
        if ($byReference && $entry['ipv4'] === [] && $entry['ipv6'] === [] && ($provider['inline'] ?? null) === false) {
            $entry['prefix_count'] = $provider['prefix_count'];
        }
        return $entry + [
            'by_reference' => $byReference,
            'unparsed_roles' => array_keys($unparsed),
            'docs' => $docs,
            'range_sets' => $sets,
            'headers' => $headers,
            'xff' => $xff,
            'proxy_hop_ja4' => array_keys($fingerprints),
        ];
    }

    /**
     * Merge a signed provider's header rows with the bundled rows, failing safe per role:
     * - edge-compute markers only remove trust, so bundled markers the signed copy lacks are kept;
     * - a critical role whose signed rows used a parse rule this release lacks keeps its bundled rows;
     * - a signed client-IP row without a companion requirement inherits the bundled one.
     * Nothing here can add trust the bundled table did not already grant.
     *
     * @param list<array<string, mixed>> $signed
     * @param list<array<string, mixed>> $bundled
     * @param list<string> $unparsed
     * @return list<array<string, mixed>>
     */
    public static function mergeHeaderRows(array $signed, array $bundled, array $unparsed): array
    {
        $requires = null;
        foreach ($bundled as $row) {
            if ($row['role'] === 'client_ip' && $row['requires'] !== null) {
                $requires ??= $row['requires'];
            }
        }
        $names = [];
        foreach ($signed as $index => $row) {
            if ($row['role'] === 'client_ip' && $row['requires'] === null && $requires !== null) {
                $signed[$index]['requires'] = $requires;
            }
            $names[$row['role']][strtolower($row['name'])] = true;
        }
        foreach ($bundled as $row) {
            $keep = $row['role'] === 'edge_compute_marker' || in_array($row['role'], $unparsed, true);
            if ($keep && !isset($names[$row['role']][strtolower($row['name'])])) {
                $signed[] = $row;
            }
        }
        return $signed;
    }

    /**
     * The declared prefix count of a by-reference (inline: false) provider or range set, or null
     * when it is inline. A by-reference entry must embed no networks and declare a positive count.
     */
    private static function referencedCount(array $entry): ?int
    {
        if (!array_key_exists('inline', $entry)) {
            if (array_key_exists('prefix_count', $entry)) {
                throw new \InvalidArgumentException('Proxy range prefix_count requires inline: false.');
            }
            return null;
        }
        if ($entry['inline'] === true) {
            return null;
        }
        $count = $entry['prefix_count'] ?? null;
        if (
            $entry['inline'] !== false
            || !is_int($count) || $count < 1 || $count > self::MAX_REFERENCED_PREFIXES
            || ($entry['ipv4'] ?? []) !== [] || ($entry['ipv6'] ?? []) !== []
        ) {
            throw new \InvalidArgumentException('Proxy range by-reference entry invalid.');
        }
        return $count;
    }

    /** documented needs a citation; inferred needs a note saying what it was inferred from. */
    private static function validateBasis(array $row, bool $cited): string
    {
        $basis = $row['basis'] ?? null;
        $note = $row['note'] ?? null;
        if (
            !in_array($basis, self::BASES, true)
            || ($note !== null && (!is_string($note) || strlen($note) > self::MAX_TEXT))
            || ($basis === 'documented' && !$cited)
            || ($basis === 'inferred' && (!is_string($note) || trim($note) === ''))
        ) {
            throw new \InvalidArgumentException('Proxy range basis invalid.');
        }
        return $basis;
    }

    /** @return list<string> */
    private static function validateLinks(mixed $links): array
    {
        if (!is_array($links) || !array_is_list($links) || count($links) > self::MAX_LINKS) {
            throw new \InvalidArgumentException('Proxy range documentation invalid.');
        }
        foreach ($links as $link) {
            if (!is_string($link) || strlen($link) > self::MAX_TEXT || !preg_match('#^https://[^\s]+$#D', $link)) {
                throw new \InvalidArgumentException('Proxy range documentation invalid.');
            }
        }
        return $links;
    }

    /** @return list<string> source URLs */
    private static function validateSources(mixed $sources): array
    {
        if (!is_array($sources) || !array_is_list($sources) || count($sources) > self::MAX_LINKS) {
            throw new \InvalidArgumentException('Proxy range sources invalid.');
        }
        $urls = [];
        foreach ($sources as $source) {
            $urls[] = is_array($source) ? ($source['url'] ?? null) : null;
        }
        return self::validateLinks($urls);
    }

    /** @return list<string> */
    private static function validateSpoofWatch(mixed $names): array
    {
        if (!is_array($names) || !array_is_list($names) || count($names) > self::MAX_ROWS) {
            throw new \InvalidArgumentException('Spoof-watch list invalid.');
        }
        $result = [];
        foreach ($names as $name) {
            if (!self::isFieldName($name)) {
                throw new \InvalidArgumentException('Spoof-watch name invalid.');
            }
            $result[strtolower($name)] ??= $name;
        }
        return array_values($result);
    }

    /** @return list<array{role: string, name: string, parse: ?string, trust: string}> */
    private static function validateGenericHeaders(mixed $rows): array
    {
        if (!is_array($rows) || !array_is_list($rows) || count($rows) > self::MAX_LINKS) {
            throw new \InvalidArgumentException('Generic header table invalid.');
        }
        $result = [];
        foreach ($rows as $row) {
            if (
                !is_array($row)
                || !is_string($row['role'] ?? null)
                || !self::isFieldName($row['name'] ?? null)
                || !is_string($row['trust'] ?? null)
                || (isset($row['parse']) && !is_string($row['parse']))
            ) {
                throw new \InvalidArgumentException('Generic header row invalid.');
            }
            // Generic headers are only ever trusted from operator-configured proxies.
            if ($row['trust'] !== 'operator_proxies_only' || !in_array($row['name'], self::GENERIC_HEADERS, true)) {
                continue;
            }
            $result[] = ['role' => $row['role'], 'name' => $row['name'], 'parse' => $row['parse'] ?? null, 'trust' => $row['trust']];
        }
        return $result;
    }

    /** An RFC 9110 field name of at most 64 bytes. */
    public static function isFieldName(mixed $name): bool
    {
        return is_string($name) && preg_match("/^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$/D", $name) === 1;
    }

    /**
     * Refuse a provider list that more than halves any provider's edge coverage in either family.
     *
     * @param array<string, array<string, mixed>> $next
     * @param array<string, array<string, mixed>> $previous
     */
    public static function refuseShrink(array $next, array $previous): void
    {
        foreach ($next as $id => $entry) {
            $before = $previous[$id] ?? null;
            // A by-reference provider embeds no ranges, so it has no coverage to compare. One that
            // still embeds edge ranges keeps the check for them.
            if ($before === null || (($entry['by_reference'] ?? false) && $entry['ipv4'] === [] && $entry['ipv6'] === [])) {
                continue;
            }
            foreach (['ipv4', 'ipv6'] as $family) {
                if (self::coverage($entry[$family]) * 2 < self::coverage($before[$family])) {
                    throw new \InvalidArgumentException('Proxy range coverage for ' . $id . ' shrank by more than half.');
                }
            }
        }
    }

    /** @param list<string> $networks Addresses covered, as a float because IPv6 overflows integers. */
    private static function coverage(array $networks): float
    {
        $total = 0.0;
        foreach ($networks as $network) {
            [$base, $bits] = explode('/', $network, 2);
            $total += 2 ** (strlen((string) inet_pton($base)) * 8 - (int) $bits);
        }
        return $total;
    }

    /** @return list<string> */
    private static function validateNetworks(array $values, int $length): array
    {
        if (count($values) > self::MAX_PROVIDER_NETWORKS) {
            throw new \InvalidArgumentException('Proxy range list oversized.');
        }
        $networks = [];
        foreach ($values as $value) {
            if (!is_string($value) || strlen($value) > 64) {
                throw new \InvalidArgumentException('Proxy range entry invalid.');
            }
            $network = NetworkAddress::normalize($value);
            [$base, $prefix] = array_pad(explode('/', $network, 2), 2, null);
            $bits = $prefix === null ? $length * 8 : (int) $prefix;
            $packed = (string) inet_pton($base);
            if (
                strlen($packed) !== $length
                || $bits < self::MIN_PREFIX[$length]
                || str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")
            ) {
                throw new \InvalidArgumentException('Proxy range entry has the wrong family or is too broad.');
            }
            $networks[$base . '/' . $bits] = true;
        }
        return array_keys($networks);
    }

    /** @return array{signed: array{issued_at: int, expires_at: int, version: string}, providers: array} */
    private function verify(string $raw, int $now, bool $allowExpired): array
    {
        if (!function_exists('sodium_crypto_sign_verify_detached')) {
            throw new \RuntimeException('Ed25519 unavailable.');
        }
        if ($this->publicKeyPath === null) {
            throw new \LogicException('No proxy range signing key configured.');
        }
        if (strlen($raw) > self::MAX_DOCUMENT) {
            throw new \InvalidArgumentException('Proxy range document oversized.');
        }
        try {
            $doc = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
        } catch (\Throwable) {
            throw new \InvalidArgumentException('Proxy range document malformed.');
        }
        $signed = is_array($doc) ? ($doc['signed'] ?? null) : null;
        if (!is_array($signed) || !is_string($doc['payload'] ?? null) || !is_string($doc['signature'] ?? null)) {
            throw new \InvalidArgumentException('Proxy range document incomplete.');
        }
        foreach (['format', 'schema', 'key_id', 'version', 'issued_at', 'expires_at', 'sha256'] as $field) {
            if (!array_key_exists($field, $signed)) {
                throw new \InvalidArgumentException('Proxy range manifest incomplete.');
            }
        }
        if (
            $signed['format'] !== 1
            || !in_array($signed['schema'], self::SCHEMAS, true)
            || !is_string($signed['key_id']) || !preg_match('/^[a-f0-9]{16}$/D', $signed['key_id'])
            || !is_string($signed['version']) || !preg_match('/^[a-f0-9]{64}$/D', $signed['version'])
            || !is_string($signed['sha256']) || !preg_match('/^[a-f0-9]{64}$/D', $signed['sha256'])
            || !is_int($signed['issued_at'])
            || !is_int($signed['expires_at'])
            || $signed['issued_at'] < 1
            || $signed['issued_at'] > $now + self::MAX_CLOCK_SKEW
            || $signed['expires_at'] <= $signed['issued_at']
            || $signed['expires_at'] > $signed['issued_at'] + self::MAX_LIFETIME
            || (!$allowExpired && $signed['expires_at'] < $now)
        ) {
            throw new \InvalidArgumentException('Proxy range manifest invalid.');
        }
        $payload = base64_decode($doc['payload'], true);
        $signature = base64_decode($doc['signature'], true);
        $public = base64_decode(trim((string) @file_get_contents($this->publicKeyPath)), true);
        if (
            $payload === false
            || $signature === false
            || strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES
            || $public === false
            || strlen($public) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
            || !hash_equals($signed['key_id'], substr(hash('sha256', $public), 0, 16))
            || !hash_equals($signed['sha256'], hash('sha256', $payload))
        ) {
            throw new \InvalidArgumentException('Proxy range identity invalid.');
        }
        $canonical = json_encode($signed, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        if (!sodium_crypto_sign_verify_detached($signature, $canonical . "\n" . $payload, $public)) {
            throw new \InvalidArgumentException('Proxy range signature invalid.');
        }
        try {
            $decoded = json_decode($payload, true, 16, JSON_THROW_ON_ERROR);
        } catch (\Throwable) {
            throw new \InvalidArgumentException('Proxy range payload malformed.');
        }
        if (!is_array($decoded) || ($decoded['schema'] ?? null) !== $signed['schema']) {
            throw new \InvalidArgumentException('Proxy range payload malformed.');
        }
        return ['signed' => $signed] + self::validateDocumentPayload($decoded);
    }

    /**
     * Signed providers win; providers absent from the signed copy keep their bundled entry.
     * A v1 signed provider keeps the bundled header table, documentation, and non-edge
     * range sets, because v1 carries only edge ranges.
     */
    private function merge(array $verified, ProxyRangeSnapshot $bundled, int $now): ProxyRangeSnapshot
    {
        $signed = $verified['signed'];
        if ($signed['issued_at'] <= $bundled->issuedAt) {
            return $bundled;
        }
        self::refuseShrink($verified['providers'], $bundled->providers);
        $providers = [];
        foreach ($verified['providers'] as $id => $entry) {
            $base = $bundled->providers[$id] ?? null;
            if ($base !== null && isset($entry['headers'], $base['headers'])) {
                $entry['headers'] = self::mergeHeaderRows($entry['headers'], $base['headers'], $entry['unparsed_roles'] ?? []);
            }
            if ($base !== null && !isset($entry['headers']) && isset($base['headers'])) {
                $entry += [
                    'docs' => $base['docs'],
                    'range_sets' => array_merge(
                        [['class' => 'cdn_edge', 'basis' => 'documented', 'ipv4' => $entry['ipv4'], 'ipv6' => $entry['ipv6']]],
                        array_values(array_filter($base['range_sets'], static fn (array $set): bool => $set['class'] !== 'cdn_edge')),
                    ),
                    'headers' => $base['headers'],
                    'xff' => $base['xff'],
                    'proxy_hop_ja4' => $base['proxy_hop_ja4'],
                ];
            }
            $providers[$id] = $entry;
        }
        $v2 = $verified['schema'] === self::SCHEMA_V2;
        return new ProxyRangeSnapshot(
            $providers + $bundled->providers,
            $signed['expires_at'] < $now ? ProxyRangeSnapshot::STATUS_STALE : ProxyRangeSnapshot::STATUS_FRESH,
            $signed['issued_at'],
            $signed['expires_at'],
            $signed['version'],
            $v2 ? $verified['spoof_watch'] : $bundled->spoofWatch,
            $v2 ? $verified['generic_headers'] : $bundled->genericHeaders,
            $v2 ? self::SCHEMA_V2 : $bundled->schema,
        );
    }

    private function installedDocument(): ?string
    {
        if ($this->path === null || !is_file($this->path) || filesize($this->path) > self::MAX_DOCUMENT) {
            return null;
        }
        $document = @file_get_contents($this->path);
        return is_string($document) ? $document : null;
    }

    /** @return array{issued_at: int, expires_at: int, version: string}|null */
    private function installedManifest(int $now): ?array
    {
        return $this->installedVerified($now)['signed'] ?? null;
    }

    /** @return array{signed: array{issued_at: int, expires_at: int, version: string}, providers: array}|null */
    private function installedVerified(int $now): ?array
    {
        $document = $this->installedDocument();
        if ($document === null) {
            return null;
        }
        try {
            return $this->verify($document, $now, true);
        } catch (\Throwable) {
            return null;
        }
    }

    private function write(string $document, string $directory): void
    {
        $tmp = tempnam($directory, '.witen-proxy-ranges-');
        if ($tmp === false) {
            throw new \RuntimeException('Cannot create proxy range file.');
        }
        try {
            if (file_put_contents($tmp, $document, LOCK_EX) === false || !chmod($tmp, 0600) || !rename($tmp, (string) $this->path)) {
                throw new \RuntimeException('Cannot persist proxy ranges.');
            }
        } finally {
            if (is_file($tmp)) {
                unlink($tmp);
            }
        }
    }
}
