<?php

declare(strict_types=1);

namespace Witen\Security;

/**
 * Which immediate peers may supply forwarded client addresses.
 *
 * Modes:
 * - off: trust no peer; forwarded headers are always ignored.
 * - auto: trust the enabled CDN providers from a ProxyRangeSnapshot plus customer networks.
 * - custom: trust customer networks only.
 *
 * Customer networks that cannot be parsed, or that cover public space with a prefix
 * shorter than /8 (IPv4) or /16 (IPv6), are ignored and reported by diagnostics().
 *
 * The operator header names the one header the customer's own proxies write: the
 * X-Forwarded-For chain (default), the RFC 7239 Forwarded chain, or X-Real-IP. It is
 * read only when the peer is a customer network, never from a CDN edge or a client.
 */
final class TrustedProxyPolicy
{
    public const MODE_OFF = 'off', MODE_AUTO = 'auto', MODE_CUSTOM = 'custom';
    public const MODES = [self::MODE_OFF, self::MODE_AUTO, self::MODE_CUSTOM];
    public const OPERATOR_X_FORWARDED_FOR = 'x-forwarded-for', OPERATOR_FORWARDED = 'forwarded', OPERATOR_X_REAL_IP = 'x-real-ip';
    public const OPERATOR_HEADERS = [self::OPERATOR_X_FORWARDED_FOR, self::OPERATOR_FORWARDED, self::OPERATOR_X_REAL_IP];
    public const MAX_CUSTOM_NETWORKS = 256, MAX_WORKER_ZONES = 64;
    /** A DNS hostname, as Cloudflare sends it in CF-Worker. */
    public const HOSTNAME_PATTERN = '/^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/D';
    /** Prefixes shorter than these that cover public space are refused or flagged as broad. */
    private const REJECT_PREFIX = [4 => 8, 16 => 16], BROAD_PREFIX = [4 => 24, 16 => 48];
    /** Never a remote client: unspecified, loopback, multicast, and reserved. */
    private const UNROUTABLE = [
        '0.0.0.0/8', '127.0.0.0/8', '224.0.0.0/4', '240.0.0.0/4', '::/128', '::1/128', 'ff00::/8',
    ];
    /** Private and local scopes, accepted from headers only when customer networks include private space. */
    private const PRIVATE = [
        '10.0.0.0/8', '100.64.0.0/10', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.168.0.0/16',
        '198.18.0.0/15', 'fc00::/7', 'fe80::/10', 'fec0::/10',
    ];

    /** @var array<int, array<int, array<string, string>>> packed length => prefix => masked network => owner */
    private array $providerIndex = [];
    /** @var array<int, array<int, array<string, string>>> */
    private array $customIndex = [];
    /** @var array<int, array<int, array<string, string>>> client_egress ranges (labels only, never trusted) */
    private array $egressIndex = [];
    /** @var array<int, array<int, array<string, string>>> */
    private static array $scopeIndex = [];

    /**
     * @param list<string> $enabledProviders
     * @param list<string> $customNetworks
     * @param list<array{value: string, reason: string}> $rejected
     * @param list<string> $broad
     * @param list<string> $unknownProviders
     */
    private function __construct(
        private readonly string $mode,
        private readonly ProxyRangeSnapshot $ranges,
        private readonly array $enabledProviders,
        private readonly bool $providerHeaders,
        private readonly array $customNetworks,
        private readonly array $rejected,
        private readonly array $broad,
        private readonly array $unknownProviders,
        private readonly bool $allowPrivateClients,
        private readonly string $operatorHeader,
        private readonly array $ownWorkerZones,
    ) {
        foreach ($ranges->providers as $id => $entry) {
            foreach (array_merge($entry['ipv4'], $entry['ipv6']) as $network) {
                self::add($this->providerIndex, $network, $id);
            }
            foreach ($ranges->classNetworks($id, 'client_egress') as $network) {
                self::add($this->egressIndex, $network, $id);
            }
        }
        foreach ($customNetworks as $network) {
            self::add($this->customIndex, $network, 'custom');
        }
        self::sort($this->providerIndex);
        self::sort($this->customIndex);
        self::sort($this->egressIndex);
    }

    /**
     * @param list<mixed> $customNetworks CIDRs or addresses of the customer's own proxies and load balancers.
     * @param list<string>|null $providers Provider ids to trust in auto mode; null trusts every provider in the snapshot.
     * @param bool $providerHeaders Honour each provider's own client header (for example CF-Connecting-IP).
     * @param string $operatorHeader The header the customer's own proxies write: one of OPERATOR_HEADERS.
     * @param list<string> $ownWorkerZones The site's own Cloudflare Worker zones. A CF-Worker subrequest from one of
     *     them is the site's own edge, so its CF-Connecting-IP is resolved as usual instead of treating it as egress.
     */
    public static function create(
        string $mode,
        array $customNetworks = [],
        ?ProxyRangeSnapshot $ranges = null,
        ?array $providers = null,
        bool $providerHeaders = true,
        string $operatorHeader = self::OPERATOR_X_FORWARDED_FOR,
        array $ownWorkerZones = [],
    ): self {
        if (!in_array($mode, self::MODES, true)) {
            throw new \InvalidArgumentException('Unknown trusted proxy mode.');
        }
        if (!in_array($operatorHeader, self::OPERATOR_HEADERS, true)) {
            throw new \InvalidArgumentException('Unknown operator proxy header.');
        }
        $zones = [];
        foreach (array_values($ownWorkerZones) as $zone) {
            if (!is_string($zone) || !preg_match(self::HOSTNAME_PATTERN, $zone) || count($ownWorkerZones) > self::MAX_WORKER_ZONES) {
                throw new \InvalidArgumentException('Worker zones must be at most ' . self::MAX_WORKER_ZONES . ' hostnames.');
            }
            $zones[strtolower($zone)] = true;
        }
        $ranges ??= (new ProxyRangeCatalog())->bundled();
        $enabled = [];
        $unknown = [];
        if ($mode === self::MODE_AUTO) {
            foreach ($providers ?? $ranges->providerIds() as $provider) {
                if (is_string($provider) && isset($ranges->providers[$provider])) {
                    $enabled[$provider] = true;
                } else {
                    $unknown[] = is_string($provider) ? substr($provider, 0, 32) : gettype($provider);
                }
            }
        }
        $accepted = [];
        $rejected = [];
        $broad = [];
        $allowPrivate = false;
        if ($mode !== self::MODE_OFF) {
            foreach (array_values($customNetworks) as $position => $value) {
                $label = is_string($value) ? substr($value, 0, 64) : gettype($value);
                if ($position >= self::MAX_CUSTOM_NETWORKS) {
                    $rejected[] = ['value' => $label, 'reason' => 'limit'];
                    continue;
                }
                $network = is_string($value) ? self::customNetwork($value) : null;
                if ($network === null) {
                    $rejected[] = ['value' => $label, 'reason' => 'invalid'];
                    continue;
                }
                [$packed, $bits] = self::split($network);
                $length = strlen($packed);
                $local = self::withinScope($packed, $bits) !== null;
                if (!$local && $bits < self::REJECT_PREFIX[$length]) {
                    $rejected[] = ['value' => $network, 'reason' => 'too_broad'];
                    continue;
                }
                if (!$local && $bits < self::BROAD_PREFIX[$length]) {
                    $broad[] = $network;
                }
                $allowPrivate = $allowPrivate || $local;
                $accepted[$network] = true;
            }
        }
        return new self(
            $mode,
            $ranges,
            array_keys($enabled),
            $providerHeaders,
            array_keys($accepted),
            $rejected,
            $broad,
            $unknown,
            $allowPrivate,
            $operatorHeader,
            array_keys($zones),
        );
    }

    /** @return list<string> The site's own Cloudflare Worker zones, lowercase. */
    public function ownWorkerZones(): array
    {
        return $this->ownWorkerZones;
    }

    /** Whether a CF-Worker zone is one of the site's own (exact, case-insensitive). */
    public function isOwnWorkerZone(?string $zone): bool
    {
        return $zone !== null && in_array(strtolower($zone), $this->ownWorkerZones, true);
    }

    /** The header customer proxies write; see OPERATOR_HEADERS. */
    public function operatorHeader(): string
    {
        return $this->operatorHeader;
    }

    public function mode(): string
    {
        return $this->mode;
    }

    public function ranges(): ProxyRangeSnapshot
    {
        return $this->ranges;
    }

    /** @return list<string> */
    public function enabledProviders(): array
    {
        return $this->enabledProviders;
    }

    public function providerHeadersEnabled(): bool
    {
        return $this->providerHeaders;
    }

    /** @return list<string> */
    public function customNetworks(): array
    {
        return $this->customNetworks;
    }

    /** @return list<array{value: string, reason: string}> reason is invalid, too_broad, or limit. */
    public function rejectedNetworks(): array
    {
        return $this->rejected;
    }

    /** @return list<string> Accepted customer networks that cover a large public block. */
    public function broadNetworks(): array
    {
        return $this->broad;
    }

    /** @return list<string> */
    public function unknownProviders(): array
    {
        return $this->unknownProviders;
    }

    /** True when customer networks include private space, so private client addresses are plausible. */
    public function allowsPrivateClients(): bool
    {
        return $this->allowPrivateClients;
    }

    /** Whether this address may supply forwarded client addresses. */
    public function trusts(string $address): bool
    {
        $packed = self::pack($address);
        return $packed !== null && $this->trustsPacked($packed);
    }

    /** The catalog provider whose ranges contain this address, whether or not it is enabled. */
    public function providerOf(string $address): ?string
    {
        $packed = self::pack($address);
        return $packed === null ? null : $this->providerOfPacked($packed);
    }

    /** @internal Packed, unmapped address. */
    public function trustsPacked(string $packed): bool
    {
        if ($this->mode === self::MODE_OFF) {
            return false;
        }
        if (self::lookup($this->customIndex, $packed) !== null) {
            return true;
        }
        $provider = $this->providerOfPacked($packed);
        return $provider !== null && in_array($provider, $this->enabledProviders, true);
    }

    /** @internal The provider confirming a trusted peer, or null when it is trusted only as a customer network. */
    public function enabledProviderOfPacked(string $packed): ?string
    {
        $provider = $this->providerOfPacked($packed);
        return $provider !== null && in_array($provider, $this->enabledProviders, true) ? $provider : null;
    }

    /** @internal */
    public function providerOfPacked(string $packed): ?string
    {
        return self::lookup($this->providerIndex, $packed);
    }

    /** @internal Whether the packed address is a customer network (never true in off mode). */
    public function isOperatorProxyPacked(string $packed): bool
    {
        return $this->mode !== self::MODE_OFF && self::lookup($this->customIndex, $packed) !== null;
    }

    /** @internal The provider whose client_egress ranges hold this address; a label, never trust. */
    public function clientEgressOfPacked(string $packed): ?string
    {
        return self::lookup($this->egressIndex, $packed);
    }

    /** @internal 'unroutable', 'private', or null for routable addresses. */
    public static function scopeOfPacked(string $packed): ?string
    {
        return self::withinScope($packed, strlen($packed) * 8);
    }

    /** Packed, IPv4-unmapped form of a valid address, or null. */
    public static function pack(string $address): ?string
    {
        $canonical = NetworkAddress::canonical($address);
        return $canonical === null ? null : (string) inet_pton($canonical);
    }

    private static function customNetwork(string $value): ?string
    {
        try {
            $network = NetworkAddress::normalize($value);
        } catch (\InvalidArgumentException) {
            return null;
        }
        [$base, $prefix] = array_pad(explode('/', $network, 2), 2, null);
        $packed = (string) inet_pton($base);
        $bits = $prefix === null ? strlen($packed) * 8 : (int) $prefix;
        // normalize() masks the base, so a network that still carries ::ffff: is at least /96.
        if (strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10) . "\xff\xff")) {
            $packed = substr($packed, 12);
            $bits -= 96;
        }
        return inet_ntop(self::mask($packed, $bits)) . '/' . $bits;
    }

    /** @return array{0: string, 1: int} */
    private static function split(string $network): array
    {
        [$base, $prefix] = explode('/', $network, 2);
        return [(string) inet_pton($base), (int) $prefix];
    }

    /** The scope that wholly contains this network, if any. */
    private static function withinScope(string $packed, int $bits): ?string
    {
        if (self::$scopeIndex === []) {
            foreach (self::UNROUTABLE as $network) {
                self::add(self::$scopeIndex, $network, 'unroutable');
            }
            foreach (self::PRIVATE as $network) {
                self::add(self::$scopeIndex, $network, 'private');
            }
            self::sort(self::$scopeIndex);
        }
        foreach (self::$scopeIndex[strlen($packed)] ?? [] as $prefix => $networks) {
            if ($prefix <= $bits && isset($networks[self::mask($packed, $prefix)])) {
                return $networks[self::mask($packed, $prefix)];
            }
        }
        return null;
    }

    private static function add(array &$index, string $network, string $owner): void
    {
        [$packed, $bits] = self::split($network);
        $index[strlen($packed)][$bits][self::mask($packed, $bits)] ??= $owner;
    }

    /** Longest prefixes first, so the most specific owner wins. */
    private static function sort(array &$index): void
    {
        foreach (array_keys($index) as $length) {
            krsort($index[$length]);
        }
    }

    private static function lookup(array $index, string $packed): ?string
    {
        foreach ($index[strlen($packed)] ?? [] as $bits => $networks) {
            $owner = $networks[self::mask($packed, $bits)] ?? null;
            if ($owner !== null) {
                return $owner;
            }
        }
        return null;
    }

    private static function mask(string $packed, int $bits): string
    {
        $length = strlen($packed);
        $mask = str_repeat("\xff", intdiv($bits, 8));
        if ($bits % 8 !== 0) {
            $mask .= chr((0xff << (8 - $bits % 8)) & 0xff);
        }
        return $packed & str_pad($mask, $length, "\0");
    }
}
