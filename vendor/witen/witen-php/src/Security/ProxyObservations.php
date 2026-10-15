<?php

declare(strict_types=1);

namespace Witen\Security;

/**
 * Bounded hourly counts of proxy misconfiguration signals over the last 24 hours.
 *
 * Holds no visitor addresses: only signal counts, CDN provider ids, and peer scopes.
 * record() returns the same instance when nothing changed, and counts saturate per
 * hour, so a platform that persists only on change writes at most a few times an hour.
 */
final class ProxyObservations
{
    public const WINDOW = 86400, CAP = 20;
    private const SIGNALS = [
        ClientIpResult::SIGNAL_CDN_PEER_UNTRUSTED,
        ClientIpResult::SIGNAL_FORWARDED_FROM_UNTRUSTED,
        ClientIpResult::SIGNAL_TRUSTED_WITHOUT_CLIENT,
    ];
    private const SCOPES = ['loopback', 'private', 'public', 'unroutable'];

    /** @param array<int, array{signals: array<string, int>, providers: array<string, true>, scopes: array<string, true>}> $buckets */
    private function __construct(private readonly array $buckets)
    {
    }

    public static function empty(): self
    {
        return new self([]);
    }

    /** Restore persisted state; malformed parts are dropped rather than trusted. */
    public static function fromArray(mixed $state): self
    {
        $buckets = [];
        $raw = is_array($state) ? ($state['buckets'] ?? null) : null;
        if (!is_array($raw)) {
            return new self([]);
        }
        foreach ($raw as $hour => $bucket) {
            if (!is_int($hour) || $hour < 0 || $hour % 3600 !== 0 || !is_array($bucket)) {
                continue;
            }
            $entry = ['signals' => [], 'providers' => [], 'scopes' => []];
            foreach (self::SIGNALS as $signal) {
                $count = $bucket['signals'][$signal] ?? null;
                if (is_int($count) && $count > 0) {
                    $entry['signals'][$signal] = min($count, self::CAP);
                }
            }
            foreach (['providers' => '/^[a-z][a-z0-9_-]{1,31}$/D', 'scopes' => null] as $field => $pattern) {
                foreach (is_array($bucket[$field] ?? null) ? $bucket[$field] : [] as $value) {
                    if (is_string($value) && ($pattern === null ? in_array($value, self::SCOPES, true) : preg_match($pattern, $value))) {
                        $entry[$field][$value] = true;
                    }
                }
            }
            if ($entry['signals'] !== []) {
                $buckets[$hour] = $entry;
            }
        }
        krsort($buckets);
        return new self(array_slice($buckets, 0, 25, true));
    }

    public function toArray(): array
    {
        $buckets = [];
        foreach ($this->buckets as $hour => $bucket) {
            $buckets[$hour] = [
                'signals' => $bucket['signals'],
                'providers' => array_keys($bucket['providers']),
                'scopes' => array_keys($bucket['scopes']),
            ];
        }
        return ['schema' => 'witen.proxy-observations/v1', 'buckets' => $buckets];
    }

    /** Count the result's signals. Returns $this when nothing changed. */
    public function record(ClientIpResult $result, ?int $now = null): self
    {
        if ($result->signals === []) {
            return $this;
        }
        $now ??= time();
        $hour = $now - $now % 3600;
        $buckets = $this->buckets;
        $bucket = $buckets[$hour] ?? ['signals' => [], 'providers' => [], 'scopes' => []];
        $changed = false;
        foreach ($result->signals as $signal) {
            $count = $bucket['signals'][$signal] ?? 0;
            if (in_array($signal, self::SIGNALS, true) && $count < self::CAP) {
                $bucket['signals'][$signal] = $count + 1;
                $changed = true;
            }
        }
        $signals = $result->signals;
        $provider = $result->knownProvider;
        if (in_array(ClientIpResult::SIGNAL_CDN_PEER_UNTRUSTED, $signals, true) && $provider !== null
            && !isset($bucket['providers'][$provider])) {
            $bucket['providers'][$provider] = true;
            $changed = true;
        }
        if (in_array(ClientIpResult::SIGNAL_FORWARDED_FROM_UNTRUSTED, $signals, true)
            && in_array($result->peerScope, self::SCOPES, true) && !isset($bucket['scopes'][$result->peerScope])) {
            $bucket['scopes'][(string) $result->peerScope] = true;
            $changed = true;
        }
        if (!$changed) {
            return $this;
        }
        $buckets[$hour] = $bucket;
        foreach (array_keys($buckets) as $key) {
            if ($key <= $now - self::WINDOW) {
                unset($buckets[$key]);
            }
        }
        return new self($buckets);
    }

    /**
     * Totals within the window.
     *
     * @return array{signals: array<string, int>, providers: list<string>, scopes: list<string>}
     */
    public function totals(?int $now = null): array
    {
        $now ??= time();
        $signals = [];
        $providers = [];
        $scopes = [];
        foreach ($this->buckets as $hour => $bucket) {
            if ($hour <= $now - self::WINDOW || $hour > $now) {
                continue;
            }
            foreach ($bucket['signals'] as $signal => $count) {
                $signals[$signal] = ($signals[$signal] ?? 0) + $count;
            }
            $providers += $bucket['providers'];
            $scopes += $bucket['scopes'];
        }
        ksort($providers);
        ksort($scopes);
        return ['signals' => $signals, 'providers' => array_keys($providers), 'scopes' => array_keys($scopes)];
    }
}
