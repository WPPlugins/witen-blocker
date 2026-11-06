<?php

declare(strict_types=1);

namespace Witen;

use Witen\Cache\FileCache;
use Witen\Transport\TransportInterface;
use Witen\Transport\HttpTransport;
use Witen\Transport\SocketTransport;
use Witen\Transport\WardenHttpTransport;
use Witen\Transport\WordPressTransport;

class Client
{
    private TransportInterface $transport;
    private ?FileCache $blocklistCache;
    private array $eventBuffer = [];
    private ?ReceiptQueue $receiptQueue;
    private ?EventQueue $eventQueue;
    private int $bufferFirstTs = 0;
    private string $siteId;
    private string $nodeId;
    private string $hmacKey = ''; // key for blocklist HMAC verification
    private string $failMode = 'open'; // 'open' or 'closed'
    /** @var array<string, mixed> */
    private array $sourcePayload;

    // In-memory blocklist cache, keyed by tier. FileCache provides the
    // cross-request snapshot; these arrays avoid repeated disk reads.
    /** @var array<string, array<int, string>> */
    private array $blocklistMem = [];

    /** @var array<string, int> */
    private array $blocklistMemAge = [];
    private int $blocklistMemTTL;
    private int $blocklistStaleTTL;

    /** @var callable|null */
    private $blocklistRefreshScheduler;

    /** @var array<string, int> */
    private array $blocklistRefreshAttempts = [];

    /** @var array<string, int> */
    private array $blocklistRefreshSuccesses = [];

    /** @var array<string, bool> */
    private array $blocklistRefreshScheduled = [];

    /** @var array<string, string|null> */
    private array $blocklistRefreshErrors = [];

    private ?string $clientLastError = null;

    public const EVENT_BATCH_SIZE = 20;
    public const EVENT_BATCH_MAX_AGE = 60;

    /** @var string[] */
    private const VALID_BLOCKLIST_TIERS = ['low', 'medium', 'high'];

    /**
     * Only https:// is allowed for collector URLs by default.
     * http:// is only permitted when explicitly opted in via allow_http.
     */
    private const VALID_COLLECTOR_SCHEMES = ['https'];
    private const INSECURE_SCHEMES = ['http'];

    public function __construct(
        TransportInterface $transport,
        ?FileCache $blocklistCache = null,
        string $siteId = '',
        string $nodeId = '',
        string $hmacKey = '',
        string $failMode = 'open',
        ?array $sourcePayload = null,
        ?ReceiptQueue $receiptQueue = null,
        ?EventQueue $eventQueue = null,
        ?int $blocklistFreshTtl = null,
        int $blocklistStaleTtl = 3600,
        ?callable $blocklistRefreshScheduler = null
    ) {
        $this->transport = $transport;
        $this->blocklistCache = $blocklistCache;
        $this->siteId = $siteId;
        $this->nodeId = $nodeId ?: $this->generateNodeId();
        $this->hmacKey = $hmacKey;
        if (!in_array($failMode, ['open', 'closed'], true)) {
            throw new \InvalidArgumentException('fail_mode must be "open" or "closed"');
        }
        $this->failMode = $failMode;
        $blocklistFreshTtl ??= $blocklistCache?->getDefaultTtl() ?? 300;
        if ($blocklistFreshTtl < 1) {
            throw new \InvalidArgumentException('blocklist fresh TTL must be >= 1 second');
        }
        if ($blocklistStaleTtl < 0) {
            throw new \InvalidArgumentException('blocklist stale TTL must be >= 0 seconds');
        }
        $this->blocklistMemTTL = $blocklistFreshTtl;
        $this->blocklistStaleTTL = $blocklistStaleTtl;
        $this->blocklistRefreshScheduler = $blocklistRefreshScheduler;
        $this->sourcePayload = $sourcePayload ?? [
            'type' => 'php-sdk',
            'site' => ['id' => $this->siteId, 'node_id' => $this->nodeId],
        ];
        $this->receiptQueue = $receiptQueue;
        $this->eventQueue = $eventQueue;
    }

    /**
     * Create a client from raw settings, auto-detecting transport.
     *
     * @throws \InvalidArgumentException If neither socket_path nor collector_url is provided,
     *                                   or if collector_url uses a disallowed scheme.
     */
    public static function create(array $config): self
    {
        $siteId = $config['site_id'] ?? '';
        $nodeId = $config['node_id'] ?? '';
        $hmacKey = (string) ($config['api_key'] ?? '');

        if (!empty($config['socket_path'])) {
            $transport = new SocketTransport(
                $config['socket_path'],
                (string) ($config['socket_credential'] ?? ''),
                (string) ($config['socket_credential_file'] ?? '')
            );
            // Warden binds the per-installation local credential to the connecting
            // Unix user. Hosted service credentials are a separate authority. Warden does not embed
            // collector HMAC headers in its local blocklist response.
            $hmacKey = '';
        } elseif (!empty($config['warden_url'])) {
            $url = (string) $config['warden_url'];
            $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
            if (!in_array($scheme, ['http', 'https'], true)) {
                throw new \InvalidArgumentException('warden_url must use http or https');
            }
            $transport = new WardenHttpTransport($url, (string) ($config['api_key'] ?? ''), $config['timeout'] ?? 5);
            $hmacKey = '';
        } elseif (!empty($config['collector_url'])) {
            $url = $config['collector_url'];
            $scheme = parse_url($url, PHP_URL_SCHEME);
            $scheme_lower = $scheme !== false && $scheme !== null ? strtolower($scheme) : '';
            // Enforce https:// by default. Allow http:// only
            // when the caller explicitly sets allow_http => true (e.g. for
            // local development or a socket proxy).
            $allow_http = !empty($config['allow_http']);
            if (!in_array($scheme_lower, self::VALID_COLLECTOR_SCHEMES, true)) {
                if ($allow_http && in_array($scheme_lower, self::INSECURE_SCHEMES, true)) {
                    // http:// explicitly allowed — proceed with warning.
                    trigger_error(
                        'Witen: collector_url uses insecure http:// — API key will be sent in cleartext',
                        E_USER_WARNING
                    );
                } else {
                    throw new \InvalidArgumentException(
                        'collector_url must use https scheme, got: ' . ($scheme ?? 'none') .
                        ' (set allow_http => true to override for local dev)'
                    );
                }
            }
            $enrollmentTransport = new HttpTransport(
                $url,
                '',
                $config['timeout'] ?? 5
            );
            $config['api_key'] = SensorCredential::resolve(
                $config,
                $enrollmentTransport
            );
            $hmacKey = (string) $config['api_key'];
            $transport = new HttpTransport(
                $url,
                $config['api_key'],
                $config['timeout'] ?? 5
            );
        } else {
            throw new \InvalidArgumentException('One of collector_url, socket_path, or warden_url must be provided.');
        }

        $freshTtl = max(1, (int) ($config['blocklist_fresh_ttl'] ?? $config['cache_ttl'] ?? 300));
        $staleTtl = max(0, (int) ($config['blocklist_stale_ttl'] ?? 3600));

        $cache = null;
        if (!empty($config['cache_dir'])) {
            $cache = new FileCache($config['cache_dir'], $freshTtl);
        }

        $queueDirectory = !empty($config['cache_dir']) ? (string) $config['cache_dir'] : sys_get_temp_dir();
        $queuePath = (string) ($config['receipt_queue_path'] ?? rtrim($queueDirectory, '/') . '/witen-' . substr(hash('sha256', $siteId ?: 'default'), 0, 16) . '-receipts.json');
        $eventQueuePath = (string) ($config['event_queue_path'] ?? rtrim($queueDirectory, '/') . '/witen-' . substr(hash('sha256', $siteId ?: 'default'), 0, 16) . '-events.json');

        return new self(
            $transport,
            $cache,
            $siteId,
            $nodeId,
            $hmacKey,
            $config['fail_mode'] ?? 'open',
            isset($config['source']) && is_array($config['source']) ? $config['source'] : null,
            new ReceiptQueue($queuePath, (int) ($config['receipt_queue_maximum'] ?? 5000)),
            new EventQueue($eventQueuePath, (int) ($config['event_queue_maximum'] ?? 5000)),
            $freshTtl,
            $staleTtl,
            isset($config['blocklist_refresh_scheduler']) && is_callable($config['blocklist_refresh_scheduler'])
                ? $config['blocklist_refresh_scheduler']
                : null
        );
    }

    /**
     * Fetch the blocklist from the collector.
     * Returns one IP per line, or false on failure.
     *
     * @param string $tier One of 'low', 'medium', 'high'.
     */
    public function fetchBlocklist(string $tier = 'medium'): string|false
    {
        $this->clientLastError = null;
        if (!in_array($tier, self::VALID_BLOCKLIST_TIERS, true)) {
            $this->clientLastError = 'Invalid blocklist tier';
            return false;
        }

        $cached = $this->readCachedBlocklist($tier);
        if ($cached !== null && $cached['age'] <= $this->blocklistMemTTL) {
            $this->setBlocklistMemory($tier, $cached['entries'], $cached['observed_at']);
            return $cached['raw'];
        }

        return $this->refreshBlocklist($tier);
    }

    /**
     * Refresh a blocklist snapshot under a per-tier cache lock.
     *
     * With a scheduler configured, callers can serve stale data and invoke
     * this method from WP-Cron, a worker, or another deferred job. A forced
     * refresh bypasses the fresh-cache check but still serializes concurrent
     * refreshes through FileCache::withLock().
     */
    public function refreshBlocklist(string $tier = 'medium', bool $force = false): string|false
    {
        $this->clientLastError = null;
        if (!in_array($tier, self::VALID_BLOCKLIST_TIERS, true)) {
            $this->setBlocklistRefreshError($tier, 'Invalid blocklist tier');
            return false;
        }

        $cacheKey = 'blocklist.' . $tier;
        if (!$force) {
            $cached = $this->readCachedBlocklist($tier);
            if ($cached !== null && $cached['age'] <= $this->blocklistMemTTL) {
                $this->setBlocklistMemory($tier, $cached['entries'], $cached['observed_at']);
                return $cached['raw'];
            }
        }

        $this->blocklistRefreshAttempts[$tier] = time();
        $refresh = function () use ($tier, $cacheKey, $force): string|false {
            if (!$force && $this->blocklistCache !== null) {
                // The lock holder may have followed another worker. Recheck
                // the cache before making a duplicate collector request.
                $cached = $this->readCachedBlocklist($tier);
                if ($cached !== null && $cached['age'] <= $this->blocklistMemTTL) {
                    $this->setBlocklistMemory($tier, $cached['entries'], $cached['observed_at']);
                    return $cached['raw'];
                }
            }

            $path = '/api/v1/blocklist/' . $tier;
            // Pass HMAC key as a header so the transport can verify
            // the response signature.
            // Blocklist consumers expect the collector's newline-delimited format.
            // Generic transports otherwise default to JSON, which can produce a
            // syntactically successful response that contains no parseable rules.
            $headers = ['Accept' => 'text/plain'];
            if ($this->hmacKey !== '') {
                $headers['X-Witen-HMAC-Key'] = $this->hmacKey;
            }
            $body = $this->transport->request('GET', $path, null, $headers);

            if ($body === false || $body === '') {
                $transportError = method_exists($this->transport, 'getLastError')
                    ? $this->transport->getLastError()
                    : null;
                return $this->setBlocklistRefreshError(
                    $tier,
                    $transportError ?? 'Blocklist refresh failed'
                );
            }

            // First-party HTTP transports verify the response header directly.
            // Custom transports retain compatibility with the embedded signature
            // framing used by older integrations and test doubles.
            if ($this->hmacKey !== ''
                && !$this->transport instanceof HttpTransport
                && !$this->transport instanceof WordPressTransport
            ) {
                $body = $this->verifyEmbeddedBlocklistHmac($body);
                if ($body === false) {
                    return $this->setBlocklistRefreshError($tier, 'Blocklist HMAC verification failed');
                }
            }

            if (!$this->containsBlocklistEntry($body)) {
                return $this->setBlocklistRefreshError($tier, 'Collector response contained no valid IP entries');
            }

            $entries = $this->parseBlocklistEntries($body);
            if ($entries === null) {
                return $this->setBlocklistRefreshError($tier, 'Collector response contained no valid IP entries');
            }
            $observedAt = time();
            $this->setBlocklistMemory($tier, $entries, $observedAt);
            $this->blocklistRefreshSuccesses[$tier] = $observedAt;
            $this->blocklistRefreshErrors[$tier] = null;
            $this->clientLastError = null;

            if ($this->blocklistCache) {
                $this->blocklistCache->set($cacheKey, $body);
            }

            return $body;
        };

        try {
            if ($this->blocklistCache) {
                $result = $this->blocklistCache->withLock($cacheKey, $refresh);
                if (is_string($result)) {
                    return $result;
                }
                if ($result === false) {
                    return false;
                }
                return $this->setBlocklistRefreshError($tier, 'Unable to acquire blocklist refresh lock');
            }
            return $refresh();
        } catch (\Throwable $exception) {
            return $this->setBlocklistRefreshError($tier, 'Blocklist refresh failed: ' . $exception->getMessage());
        } finally {
            unset($this->blocklistRefreshScheduled[$tier]);
        }
    }

    /**
     * Return freshness and refresh information for one blocklist tier.
     * No network request is made by this method.
     *
     * @return array{tier:string,state:string,age_seconds:int|null,entries:int,last_refresh_attempt:int,last_refresh_success:int,last_error:string|null}
     */
    public function getBlocklistStatus(string $tier = 'medium'): array
    {
        $now = time();
        $cached = $this->readCachedBlocklist($tier);
        $age = null;
        $entries = 0;
        if (isset($this->blocklistMem[$tier], $this->blocklistMemAge[$tier])) {
            $age = max(0, $now - $this->blocklistMemAge[$tier]);
            $entries = count($this->blocklistMem[$tier]);
        } elseif ($cached !== null) {
            $age = $cached['age'];
            $entries = count($cached['entries']);
        }

        $state = $age === null
            ? 'unavailable'
            : ($age <= $this->blocklistMemTTL
                ? 'fresh'
                : ($age <= $this->blocklistMemTTL + $this->blocklistStaleTTL ? 'stale' : 'expired'));

        return [
            'tier' => $tier,
            'state' => $state,
            'age_seconds' => $age,
            'entries' => $entries,
            'last_refresh_attempt' => $this->blocklistRefreshAttempts[$tier] ?? 0,
            'last_refresh_success' => $this->blocklistRefreshSuccesses[$tier] ?? 0,
            'last_error' => $this->blocklistRefreshErrors[$tier] ?? $this->clientLastError,
        ];
    }

    public function needsBlocklistRefresh(string $tier = 'medium'): bool
    {
        return ($this->getBlocklistStatus($tier)['state'] ?? 'unavailable') !== 'fresh';
    }

    /** @return array{raw:string,entries:array<int,string>,age:int,observed_at:int}|null */
    private function readCachedBlocklist(string $tier): ?array
    {
        if (!$this->blocklistCache) {
            return null;
        }
        $key = 'blocklist.' . $tier;
        try {
            // Content and mtime must describe the same open file. Separate reads
            // can pair an expired body with a newly replaced file's timestamp.
            $snapshot = $this->blocklistCache->snapshot($key);
            $raw = $snapshot['body'] ?? null;
            $observedAt = $snapshot['updated_at'] ?? null;
            if (!is_string($raw) || $raw === '' || !is_int($observedAt)) {
                return null;
            }
            $entries = $this->parseBlocklistEntries($raw);
            if ($entries === null) {
                return null;
            }
            return [
                'raw' => $raw,
                'entries' => $entries,
                'age' => max(0, time() - $observedAt),
                'observed_at' => $observedAt,
            ];
        } catch (\Throwable) {
            return null;
        }
    }

    /** @param array<int, string> $entries */
    private function setBlocklistMemory(string $tier, array $entries, int $observedAt): void
    {
        $this->blocklistMem[$tier] = $entries;
        $this->blocklistMemAge[$tier] = $observedAt;
    }

    /** @return array<int, string>|null */
    private function parseBlocklistEntries(string $body): ?array
    {
        $entries = [];
        foreach (preg_split('/\R/', $body) ?: [] as $line) {
            $entry = trim($line);
            if ($entry === '' || $entry[0] === '#' || $entry[0] === "\0") {
                continue;
            }
            if (filter_var($entry, FILTER_VALIDATE_IP) !== false) {
                $entries[] = $entry;
                continue;
            }
            if (preg_match('/^(.+)\/(\d{1,3})$/', $entry, $match) !== 1) {
                continue;
            }
            $network = filter_var($match[1], FILTER_VALIDATE_IP);
            $maxPrefix = str_contains($match[1], ':') ? 128 : 32;
            if ($network !== false && (int) $match[2] <= $maxPrefix) {
                $entries[] = $entry;
            }
        }
        return $entries === [] ? null : array_values(array_unique($entries));
    }

    private function scheduleBlocklistRefresh(string $tier): void
    {
        if (!$this->blocklistRefreshScheduler || isset($this->blocklistRefreshScheduled[$tier])) {
            return;
        }
        $this->blocklistRefreshScheduled[$tier] = true;
        try {
            ($this->blocklistRefreshScheduler)($this, $tier);
        } catch (\Throwable $exception) {
            unset($this->blocklistRefreshScheduled[$tier]);
            $this->setBlocklistRefreshError($tier, 'Blocklist refresh scheduler failed: ' . $exception->getMessage());
        }
    }

    private function setBlocklistRefreshError(string $tier, string $message): bool
    {
        $this->blocklistRefreshErrors[$tier] = $message;
        $this->clientLastError = $message;
        return false;
    }

    private function containsBlocklistEntry(string $body): bool
    {
        foreach (preg_split('/\R/', $body) ?: [] as $line) {
            $entry = trim($line);
            if (filter_var($entry, FILTER_VALIDATE_IP) !== false) {
                return true;
            }
            if (preg_match('/^(.+)\/(\d{1,3})$/', $entry, $match) !== 1) {
                continue;
            }
            $network = filter_var($match[1], FILTER_VALIDATE_IP);
            if ($network === false) {
                continue;
            }
            $maxPrefix = str_contains($match[1], ':') ? 128 : 32;
            if ((int) $match[2] <= $maxPrefix) {
                return true;
            }
        }
        return false;
    }

    private function verifyEmbeddedBlocklistHmac(string $body): string|false
    {
        $newline = strpos($body, "\n");
        if ($newline === false) {
            return false;
        }
        $firstLine = substr($body, 0, $newline);
        $content = substr($body, $newline + 1);
        if (!preg_match('/^#\s*HMAC-SHA256:\s*([0-9a-fA-F]{64})\s*$/', $firstLine, $match)) {
            return false;
        }
        $expected = hash_hmac('sha256', $content, $this->hmacKey);
        return hash_equals($expected, $match[1]) ? $content : false;
    }

    /**
     * Submit a batch of events to the Collector, or to Warden in socket mode.
     *
     * Any category is accepted. Categories missing from the Collector's
     * contract (see EventCategories) are stored but never scored or published.
     */
    public function submitEvents(array $events): bool
    {
        try {
            foreach ($events as $event) {
                ReportedOutcome::validateEvent($event);
            }
        } catch (\InvalidArgumentException $error) {
            $this->clientLastError = $error->getMessage();
            return false;
        }
        $events = array_values(array_filter($events, static fn (array $event): bool =>
            !is_string($event['ip'] ?? null) || !Security\NetworkAddress::isLocalMachine($event['ip'])
        ));
        if (empty($events)) {
            return true;
        }

        $payload = [
            'source' => $this->sourcePayload,
            'events' => $events,
        ];

        $json = json_encode($payload);
        if ($json === false) {
            return false;
        }

        $result = $this->transport->request('POST', '/api/v1/events', $json);
        if ($result === false) {
            return false;
        }
        if (!$this->usesWardenTransport()) {
            return true;
        }

        return $this->validateWardenEventAcknowledgement($result, count($events));
    }

    public function enqueueDecisionReceipt(DecisionReceipt $receipt): bool
    {
        if (Security\NetworkAddress::isLocalMachine(substr($receipt->subject, 3))) {
            return true;
        }
        return $this->receiptQueue !== null && $this->receiptQueue->enqueue($receipt);
    }

    /** Persist an actuator lifecycle receipt without making a transport call. */
    public function queueDecisionReceipt(DecisionReceipt $receipt): bool
    {
        return $this->enqueueDecisionReceipt($receipt);
    }

    /** @return array<string, int|bool|null> */
    public function eventQueueHealth(?int $now = null): array
    {
        if ($this->eventQueue !== null) {
            return $this->eventQueue->health($now);
        }
        $now ??= time();
        return [
            'available' => true,
            'depth' => count($this->eventBuffer),
            'capacity' => self::EVENT_BATCH_SIZE,
            'enqueued_total' => count($this->eventBuffer),
            'sent_total' => 0,
            'dropped_total' => 0,
            'discarded_total' => 0,
            'started_at' => $this->bufferFirstTs > 0 ? $this->bufferFirstTs : null,
            'last_sent_at' => null,
            'oldest_age_sec' => $this->bufferFirstTs > 0 ? max(0, $now - $this->bufferFirstTs) : 0,
        ];
    }

    /** @return array<string, int|bool|null> */
    public function receiptQueueHealth(?int $now = null): array
    {
        if ($this->receiptQueue !== null) {
            return $this->receiptQueue->health($now);
        }
        return ['available' => true, 'depth' => 0, 'capacity' => 0, 'oldest_age_sec' => 0];
    }

    public function usesWardenTransport(): bool
    {
        return $this->transport instanceof SocketTransport || $this->transport instanceof WardenHttpTransport;
    }

    /** Persist an actuator lifecycle receipt before attempting delivery. */
    public function recordDecisionReceipt(DecisionReceipt $receipt): bool
    {
        if (Security\NetworkAddress::isLocalMachine(substr($receipt->subject, 3))) {
            return true;
        }
        if ($this->receiptQueue === null) {
            return $this->deliverDecisionReceipt($receipt->toArray());
        }
        if (!$this->receiptQueue->enqueue($receipt)) {
            return false;
        }
        return $this->syncDecisionReceipts();
    }

    /** Retry a bounded batch. Successfully accepted items are acknowledged. */
    public function syncDecisionReceipts(): bool
    {
        if ($this->receiptQueue === null) {
            return true;
        }
        if (!($this->receiptQueue->health()['available'] ?? false)) {
            $this->clientLastError = 'Receipt queue is unavailable';
            return false;
        }
        foreach ($this->receiptQueue->pending(100) as $receipt) {
            if (!$this->deliverDecisionReceipt($receipt)) {
                return false;
            }
            if (!$this->receiptQueue->acknowledge((string) $receipt['id'], (int) $receipt['updated_at'])) {
                return false;
            }
        }
        return true;
    }

    /** @param array<string, mixed> $receipt */
    private function deliverDecisionReceipt(array $receipt): bool
    {
        if (Security\NetworkAddress::isLocalMachine(substr((string) ($receipt['subject'] ?? ''), 3))) {
            return true;
        }
        $path = ($this->transport instanceof SocketTransport || $this->transport instanceof WardenHttpTransport)
            ? '/v1/receipts' : '/api/v1/receipts';
        $body = json_encode($receipt, JSON_UNESCAPED_SLASHES);
        return $body !== false && $this->transport->request('POST', $path, $body) !== false;
    }

    public function submitHeartbeat(): bool
    {
        $json = json_encode([
            'source' => $this->sourcePayload,
            'events' => [],
        ]);
        if ($json === false) {
            return false;
        }
        $result = $this->transport->request('POST', '/api/v1/events', $json);
        if ($result === false) {
            return false;
        }
        return !$this->usesWardenTransport() || $this->validateWardenEventAcknowledgement($result, 0);
    }

    private function validateWardenEventAcknowledgement(string $result, int $expected): bool
    {
        try {
            $acknowledgement = json_decode($result, true, 8, JSON_THROW_ON_ERROR);
        } catch (\Throwable) {
            $this->clientLastError = 'Warden returned an invalid event acknowledgement';
            return false;
        }
        if (
            !is_array($acknowledgement)
            || ($acknowledgement['status'] ?? '') !== 'ok'
            || ($acknowledgement['acknowledgement'] ?? '') !== 'durable'
            || !in_array($acknowledgement['accepted'] ?? null, [$expected, (string) $expected], true)
        ) {
            $this->clientLastError = 'Warden did not durably acknowledge the event batch';
            return false;
        }
        return true;
    }

    /**
     * Buffer an event for batched submission.
     *
     * Any category is accepted. Categories missing from the Collector's
     * contract (see EventCategories) are stored but never scored or published.
     */
    public function bufferEvent(array $event): void
    {
        if (is_string($event['ip'] ?? null) && Security\NetworkAddress::isLocalMachine($event['ip'])) {
            return;
        }
        $event = $this->normalizeBufferedEvent($event);
        $now = time();

        if ($this->eventQueue !== null) {
            if (!$this->eventQueue->enqueue($event, $now)) {
                $this->clientLastError = 'Event queue is full or unavailable';
                return;
            }
            $pending = $this->eventQueue->pending(self::EVENT_BATCH_SIZE);
            if (count($pending) >= self::EVENT_BATCH_SIZE || ($pending !== [] && ($now - (int) $pending[0]['created_at']) >= self::EVENT_BATCH_MAX_AGE)) {
                $this->flushEvents();
            }
            return;
        }

        if (empty($this->eventBuffer)) {
            $this->bufferFirstTs = $now;
        }

        $this->eventBuffer[] = $event;

        if (count($this->eventBuffer) >= self::EVENT_BATCH_SIZE
            || ($now - $this->bufferFirstTs) >= self::EVENT_BATCH_MAX_AGE
        ) {
            $this->flushEvents();
        }
    }

    /**
     * Remove query strings, and headers outside the shared allowlist, before request metadata
     * enters durable storage. The SDK never adds headers itself; this bounds what integrations pass.
     */
    private function normalizeBufferedEvent(array $event): array
    {
        $event['event_id'] ??= bin2hex(random_bytes(16));
        if (array_key_exists('headers', $event)) {
            $headers = is_array($event['headers']) ? Security\HeaderPolicy::default()->sanitizeHeaders($event['headers']) : [];
            if ($headers === []) {
                unset($event['headers']);
            } else {
                $event['headers'] = $headers;
            }
        }
        if (isset($event['raw_line']) && is_string($event['raw_line'])) {
            $event['raw_line'] = Security\HeaderPolicy::default()->sanitizeRawLine($event['raw_line'])[0];
        }
        if (isset($event['request_uri']) && is_scalar($event['request_uri'])) {
            $uri = substr((string) $event['request_uri'], 0, 4096);
            $path = parse_url($uri, PHP_URL_PATH);
            $event['request_uri'] = is_string($path) && str_starts_with($path, '/')
                ? substr($path, 0, 2048)
                : '/';
        }
        return $event;
    }

    /**
     * Flush the event buffer to the collector.
     */
    public function flushEvents(): bool
    {
        if ($this->eventQueue !== null) {
            $pending = $this->eventQueue->pending(100);
            if ($pending === []) return $this->eventQueue->health()['available'] ?? false;
            $discarded = array_filter($pending, static fn (array $item): bool =>
                is_string($item['event']['ip'] ?? null) && Security\NetworkAddress::isLocalMachine($item['event']['ip'])
            );
            if ($discarded !== [] && !$this->eventQueue->acknowledge(array_column($discarded, 'id'), false)) return false;
            $pending = array_diff_key($pending, $discarded);
            if ($pending === []) return true;
            $events = array_map(static fn(array $item): array => $item['event'], $pending);
            if (!$this->submitEvents($events)) return false;
            return $this->eventQueue->acknowledge(array_column($pending, 'id'), true);
        }
        if (empty($this->eventBuffer)) {
            return true;
        }

        $events = $this->eventBuffer;

        if (!$this->submitEvents($events)) {
            return false;
        }

        $this->eventBuffer = [];
        $this->bufferFirstTs = 0;

        return true;
    }

    /**
     * Fetch feature flags and tier from the collector.
     */
    public function fetchFeatures(): ?array
    {
        $body = $this->transport->request('GET', '/api/v1/features');

        if ($body === false || $body === '') {
            return null;
        }

        $data = json_decode($body, true);
        return is_array($data) ? $data : null;
    }

    /**
     * Fetch the collector-managed bot identity catalog.
     * Schema validation remains the integration's responsibility so newer
     * catalog fields can be introduced without coupling the SDK to them.
     */
    public function fetchBotData(): ?array
    {
        $body = $this->transport->request('GET', '/api/v1/bot-data');
        if ($body === false || $body === '' || strlen($body) >= 10 * 1024 * 1024) {
            return null;
        }
        try {
            $data = json_decode($body, true, 32, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }
        return is_array($data) ? $data : null;
    }

    /** Fetch the signed malware catalog document without decoding it. */
    public function fetchMalwareCatalog(): ?string
    {
        $body = $this->transport->request('GET', '/api/v1/malware-catalog');
        if ($body === false || $body === '' || strlen($body) > (2 * 1024 * 1024) + 65536) {
            return null;
        }
        return $body;
    }

    /** Fetch bounded collector context such as Tor exit nodes. */
    public function fetchOutboundBadIPs(string $category, int $limit = 10000): ?array
    {
        if (!preg_match('/^[a-z][a-z0-9_-]{0,31}$/', $category) || $limit < 1 || $limit > 10000) return null;
        $path = '/api/v1/bad-ips/outbound?' . http_build_query(['category' => $category, 'limit' => $limit]);
        $body = $this->transport->request('GET', $path);
        if ($body === false || $body === '' || strlen($body) > 2 * 1024 * 1024) return null;
        try {
            $data = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }
        return is_array($data) ? $data : null;
    }

    /**
     * Fetch aggregate network stats.
     */
    public function fetchStats(): ?array
    {
        $body = $this->transport->request('GET', '/api/v1/stats');

        if ($body === false || $body === '') {
            return null;
        }

        $data = json_decode($body, true);
        return is_array($data) ? $data : null;
    }

    /**
     * Fetch network stats scoped to a specific sensor.
     */
    public function fetchNetworkStats(?string $sensorId = null): ?array
    {
        $path = '/api/v1/network-stats';
        if ($sensorId !== null) {
            $path .= '?' . http_build_query(['sensor_id' => $sensorId]);
        }

        $body = $this->transport->request('GET', $path);

        if ($body === false || $body === '') {
            return null;
        }

        $data = json_decode($body, true);
        return is_array($data) ? $data : null;
    }

    /**
     * Resolve ASN/organization info for an IP.
     */
    public function resolveASN(string $ip): ?array
    {
        // PHP-M5: $ip is validated by filter_var(FILTER_VALIDATE_IP) above.
        // Only a valid IP address reaches urlencode() — safe for URL path
        // interpolation without risk of arbitrary string injection.
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $path = '/api/v1/asn/' . urlencode($ip);
        $body = $this->transport->request('GET', $path);

        if ($body === false || $body === '') {
            return null;
        }

        $data = json_decode($body, true);
        return is_array($data) ? $data : null;
    }

    /**
     * Fetch bad IPs list (paginated).
     */
    public function fetchBadIPs(int $limit = 100, int $offset = 0): ?array
    {
        if ($limit < 1) {
            $limit = 100;
        }

        $path = '/api/v1/bad-ips?' . http_build_query([
            'limit' => $limit,
            'offset' => $offset,
        ]);

        $body = $this->transport->request('GET', $path);

        if ($body === false || $body === '') {
            return null;
        }

        $data = json_decode($body, true);
        return is_array($data) ? $data : null;
    }

    /**
     * Manually block an IP across the fleet via the collector's Redis-backed
     * coordination endpoint. durationSec of 0 means permanent (the collector
     * caps it at 365 days). Returns true on success.
     */
    public function blockIp(string $ip, int $durationSec = 0): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }
        $body = json_encode(['ip' => $ip, 'duration_sec' => $durationSec]);
        if ($body === false) {
            return false;
        }
        $result = $this->transport->request('POST', '/api/v1/coordination/block', $body);
        return $result !== false;
    }

    /**
     * Remove a manual fleet-wide block for an IP.
     */
    public function unblockIp(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }
        $body = json_encode(['ip' => $ip]);
        if ($body === false) {
            return false;
        }
        $result = $this->transport->request('POST', '/api/v1/coordination/unblock', $body);
        return $result !== false;
    }

    /**
     * List registered sensors. Pass a license key hash to scope the result
     * to that license's sensors.
     */
    public function fetchSensors(?string $licenseKeyHash = null): ?array
    {
        $path = '/api/v1/sensors';
        if ($licenseKeyHash !== null && $licenseKeyHash !== '') {
            $path .= '?' . http_build_query(['license_key_hash' => $licenseKeyHash]);
        }

        $body = $this->transport->request('GET', $path);
        if ($body === false || $body === '') {
            return null;
        }

        $data = json_decode($body, true);
        return is_array($data) ? $data : null;
    }

    /**
     * Fetch fleet security alerts (warden compromise / attack surge).
     */
    public function fetchAlerts(int $limit = 200, ?array $sensorIds = null): ?array
    {
        if ($limit < 1) {
            $limit = 200;
        }

        $params = ['limit' => $limit];
        if ($sensorIds !== null && count($sensorIds) > 0) {
            $params['sensor_ids'] = implode(',', $sensorIds);
        }

        $body = $this->transport->request('GET', '/api/v1/alerts?' . http_build_query($params));
        if ($body === false || $body === '') {
            return null;
        }

        $data = json_decode($body, true);
        return is_array($data) ? $data : null;
    }

    /**
     * Add purchased extra instances to a license key. Accepts either the
     * admin key or the license owner's key (self-service purchase).
     */
    public function addLicenseExtraInstances(string $hash, int $count): bool
    {
        if ($count < 1) {
            return false;
        }
        $body = json_encode(['count' => $count]);
        if ($body === false) {
            return false;
        }
        $result = $this->transport->request(
            'POST',
            '/api/v1/licenses/' . rawurlencode($hash) . '/extra',
            $body
        );
        return $result !== false;
    }

    /**
     * Get the last error message from the transport layer.
     */
    public function getLastError(): ?string
    {
        if ($this->clientLastError !== null) {
            return $this->clientLastError;
        }
        if (method_exists($this->transport, 'getLastError')) {
            return $this->transport->getLastError();
        }
        return null;
    }

    public function getSiteId(): string
    {
        return $this->siteId;
    }

    public function getNodeId(): string
    {
        return $this->nodeId;
    }

    public function getTransport(): TransportInterface
    {
        return $this->transport;
    }

    /**
     * Report installed plugin versions for CVE tracking.
     *
     * @param array $plugins Array of ['plugin_type' => '...', 'plugin_name' => '...', 'plugin_version' => '...']
     */
    public function reportPlugins(array $plugins, ?string $sensorId = null): bool
    {
        foreach ($plugins as $plugin) {
            $payload = [
                'plugin_type'    => $plugin['plugin_type'] ?? '',
                'plugin_name'    => $plugin['plugin_name'] ?? '',
                'plugin_version' => $plugin['plugin_version'] ?? '',
            ];
            if ($sensorId !== null) {
                $payload['sensor_id'] = $sensorId;
            }

            $result = $this->transport->request(
                'POST',
                '/api/v1/customer-plugins',
                json_encode($payload)
            );
            if ($result === false) {
                return false;
            }
        }
        return true;
    }

    /** Maximum items per inventory kind, matching the collector's limits. */
    public const INVENTORY_LIMITS = [
        'wordpress-plugin' => 5000,
        'wordpress-theme'  => 5000,
        'os-package'       => 20000,
    ];

    /**
     * Largest uncompressed inventory body the collector accepts. The SDK
     * transports send JSON as is; only zstd-compressed requests (as Warden
     * sends) may be larger.
     */
    public const INVENTORY_MAX_BODY_BYTES = 1024 * 1024;

    private const INVENTORY_PLATFORM_FIELDS = ['id', 'id_like', 'version_id', 'version_codename'];

    /**
     * Replace the complete installed-software inventory of one kind for this
     * sensor. The collector swaps the stored set atomically; an empty $items
     * list clears it, which is what an integration sends when its operator
     * opts out.
     *
     * Items carry `name` and `version`, plus `active` (bool) for WordPress
     * kinds, or `source` and `arch` for os-package. $platform holds the raw
     * /etc/os-release fields and is required for os-package only; other
     * kinds send no platform field.
     *
     * Invalid input is refused before any request: the method returns false
     * and getLastError() names the problem. Nothing is truncated or repaired.
     *
     * @param list<array<string, mixed>> $items
     * @param array<string, string>|null $platform
     */
    public function reportInventory(string $kind, array $items, ?string $sensorId = null, ?array $platform = null): bool
    {
        $this->clientLastError = null;
        $body = self::inventoryBody($kind, $items, $sensorId, $platform, $error);
        if ($body === null) {
            $this->clientLastError = $error;
            return false;
        }
        return $this->transport->request('POST', '/api/v1/inventory', $body) !== false;
    }

    /**
     * Build the validated JSON body for reportInventory(), or null with $error.
     *
     * @param list<array<string, mixed>> $items
     * @param array<string, string>|null $platform
     */
    public static function inventoryBody(string $kind, array $items, ?string $sensorId, ?array $platform, ?string &$error = null): ?string
    {
        $error = null;
        if (!isset(self::INVENTORY_LIMITS[$kind])) {
            $error = 'Unknown inventory kind';
            return null;
        }
        if (!array_is_list($items)) {
            $error = 'Inventory items must be a list';
            return null;
        }
        if (count($items) > self::INVENTORY_LIMITS[$kind]) {
            $error = 'Inventory exceeds ' . self::INVENTORY_LIMITS[$kind] . ' items';
            return null;
        }
        $sensorId ??= '';
        if (!self::inventoryText($sensorId, 0, 128)) {
            $error = 'Invalid sensor identifier';
            return null;
        }
        $packages = $kind === 'os-package';
        if ($packages !== ($platform !== null)) {
            $error = $packages ? 'os-package inventory requires a platform' : 'Only os-package inventory carries a platform';
            return null;
        }
        if ($platform !== null) {
            if (array_diff(array_keys($platform), self::INVENTORY_PLATFORM_FIELDS) !== [] || !isset($platform['id'])) {
                $error = 'Invalid platform fields';
                return null;
            }
            $normalized = [];
            foreach (self::INVENTORY_PLATFORM_FIELDS as $field) {
                $value = $platform[$field] ?? '';
                if (!is_string($value) || !self::inventoryText($value, $field === 'id' ? 1 : 0, 100)) {
                    $error = 'Invalid platform field: ' . $field;
                    return null;
                }
                $normalized[$field] = $value;
            }
            $platform = $normalized;
        }

        $allowed = $packages ? ['name', 'version', 'source', 'arch'] : ['name', 'version', 'active'];
        $seen = [];
        $clean = [];
        foreach ($items as $index => $item) {
            if (!is_array($item) || array_diff(array_keys($item), $allowed) !== []) {
                $error = 'Invalid inventory item at index ' . $index;
                return null;
            }
            $name = $item['name'] ?? null;
            $version = $item['version'] ?? null;
            if (!is_string($name) || !self::inventoryText($name, 1, 200)
                || !is_string($version) || !self::inventoryText($version, 1, 100)) {
                $error = 'Invalid inventory name or version at index ' . $index;
                return null;
            }
            $entry = ['name' => $name, 'version' => $version];
            if (array_key_exists('active', $item)) {
                if (!is_bool($item['active'])) {
                    $error = 'Invalid active flag at index ' . $index;
                    return null;
                }
                $entry['active'] = $item['active'];
            }
            foreach (['source' => 200, 'arch' => 64] as $field => $maximum) {
                if (!array_key_exists($field, $item)) {
                    continue;
                }
                if (!is_string($item[$field]) || !self::inventoryText($item[$field], 1, $maximum)) {
                    $error = 'Invalid ' . $field . ' at index ' . $index;
                    return null;
                }
                $entry[$field] = $item[$field];
            }
            $identity = $packages ? $name . "\0" . ($entry['arch'] ?? '') : $name;
            if (isset($seen[$identity])) {
                $error = 'Duplicate inventory item: ' . $name;
                return null;
            }
            $seen[$identity] = true;
            $clean[] = $entry;
        }

        // Only os-package carries a platform. Other kinds leave the field out
        // rather than send null: Warden forwards WordPress lists through a
        // closed decoder that refuses fields it does not know.
        $report = ['sensor_id' => $sensorId, 'kind' => $kind];
        if ($platform !== null) {
            $report['platform'] = $platform;
        }
        $report['items'] = $clean;
        $body = json_encode($report, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($body === false) {
            $error = 'Inventory could not be encoded';
            return null;
        }
        if (strlen($body) > self::INVENTORY_MAX_BODY_BYTES) {
            $error = 'Inventory exceeds ' . self::INVENTORY_MAX_BODY_BYTES . ' bytes';
            return null;
        }
        return $body;
    }

    /** Valid UTF-8 within a byte length, with no C0, DEL or C1 control characters. */
    private static function inventoryText(string $value, int $minimum, int $maximum): bool
    {
        $length = strlen($value);
        return $length >= $minimum && $length <= $maximum
            && preg_match('/\A[^\x{00}-\x{1F}\x{7F}-\x{9F}]*\z/u', $value) === 1;
    }

    /**
     * Check whether an IP is on the blocklist for a given tier.
     * Fresh data is served from memory. During the stale grace window, a
     * configured scheduler is notified and the last valid snapshot is used
     * immediately; without a scheduler, refresh falls back to synchronous
     * compatibility behavior.
     */
    public function isBlocked(string $ip, string $tier = 'medium'): bool
    {
        if (Security\NetworkAddress::isLocalMachine($ip)) {
            return false;
        }
        if ($this->transport instanceof SocketTransport && filter_var($ip, FILTER_VALIDATE_IP) !== false) {
            $decisions = $this->transport->checkBlocked([$ip]);
            if ($decisions !== false) {
                $canonical = inet_ntop((string) inet_pton($ip));
                return $canonical !== false && ($decisions[$canonical] ?? false);
            }
        }

        $now = time();
        if (isset($this->blocklistMem[$tier], $this->blocklistMemAge[$tier])) {
            $memoryAge = max(0, $now - $this->blocklistMemAge[$tier]);
            if ($memoryAge <= $this->blocklistMemTTL) {
                return $this->matchBlocklist($ip, $this->blocklistMem[$tier]);
            }
        }

        $cached = $this->readCachedBlocklist($tier);
        if ($cached !== null) {
            if ($cached['age'] <= $this->blocklistMemTTL) {
                $this->setBlocklistMemory($tier, $cached['entries'], $cached['observed_at']);
                return $this->matchBlocklist($ip, $cached['entries']);
            }

            $maxStaleAge = $this->blocklistMemTTL + $this->blocklistStaleTTL;
            if ($cached['age'] <= $maxStaleAge) {
                $this->setBlocklistMemory($tier, $cached['entries'], $cached['observed_at']);
                if ($this->blocklistRefreshScheduler) {
                    $this->scheduleBlocklistRefresh($tier);
                    return $this->matchBlocklist($ip, $cached['entries']);
                }

                // Generic PHP cannot guarantee detached background execution.
                // Try to refresh now, but keep serving the valid stale snapshot
                // if the collector is unavailable.
                $refreshed = $this->refreshBlocklist($tier);
                if ($refreshed !== false && isset($this->blocklistMem[$tier])) {
                    return $this->matchBlocklist($ip, $this->blocklistMem[$tier]);
                }
                return $this->matchBlocklist($ip, $cached['entries']);
            }
        }

        if (isset($this->blocklistMem[$tier], $this->blocklistMemAge[$tier])) {
            $memoryAge = max(0, $now - $this->blocklistMemAge[$tier]);
            if ($memoryAge <= $this->blocklistMemTTL + $this->blocklistStaleTTL) {
                if ($this->blocklistRefreshScheduler) {
                    $this->scheduleBlocklistRefresh($tier);
                    return $this->matchBlocklist($ip, $this->blocklistMem[$tier]);
                }

                $refreshed = $this->refreshBlocklist($tier);
                if ($refreshed !== false && isset($this->blocklistMem[$tier])) {
                    return $this->matchBlocklist($ip, $this->blocklistMem[$tier]);
                }
                return $this->matchBlocklist($ip, $this->blocklistMem[$tier]);
            }
        }

        $raw = $this->refreshBlocklist($tier);
        if ($raw !== false && isset($this->blocklistMem[$tier])) {
            return $this->matchBlocklist($ip, $this->blocklistMem[$tier]);
        }

        // There is no usable snapshot. Preserve the documented outage policy.
        return $this->failMode === 'closed';
    }

    /**
     * Check if an IP matches any entry in the blocklist.
     *
     * Supports both exact IP matches and CIDR range matching using
     * inet_pton() for correct IPv4 and IPv6 handling.
     *
     * @param string $ip      The IP address to check.
     * @param array  $entries Array of IP/CIDR strings from the blocklist.
     * @return bool True if the IP matches any entry.
     */
    private function matchBlocklist(string $ip, array $entries): bool
    {
        $packed = @inet_pton($ip);
        if ($packed === false) {
            return false; // invalid IP
        }

        foreach ($entries as $entry) {
            // Fast path: exact match.
            if ($entry === $ip || (!str_contains($entry, '/') && @inet_pton($entry) === $packed)) {
                return true;
            }

            // CIDR match: entry contains '/'.
            if (strpos($entry, '/') !== false) {
                if ($this->matchCidr($packed, $entry)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Check if a packed IP matches a CIDR range.
     *
     * @param string $packed The inet_pton-packed IP address.
     * @param string $cidr   The CIDR notation (e.g., "192.168.0.0/24").
     * @return bool True if the IP is within the CIDR range.
     */
    private function matchCidr(string $packed, string $cidr): bool
    {
        $parts = explode('/', $cidr, 2);
        if (count($parts) !== 2) {
            return false;
        }
        $network = $parts[0];
        $prefix_len = (int) $parts[1];

        $packed_network = @inet_pton($network);
        if ($packed_network === false) {
            return false;
        }

        // Validate that host bits are zero (network address was applied).
        // Only check when prefix_len > 0; /0 matches everything anyway.
        if ($prefix_len > 0 && $packed_network !== $this->applyMask($packed_network, $prefix_len)) {
            trigger_error(
                "Blocklist CIDR entry '{$cidr}' has non-zero host bits; "
                . "consider using the network address instead.",
                E_USER_WARNING
            );
        }

        // IPv4 and IPv6 must be the same length.
        if (strlen($packed) !== strlen($packed_network)) {
            return false;
        }

        $total_bits = strlen($packed) * 8; // 32 for IPv4, 128 for IPv6
        if ($prefix_len < 0 || $prefix_len > $total_bits) {
            return false;
        }

        // Match prefix bits.
        if ($prefix_len === 0) {
            return true; // /0 matches everything
        }

        $full_bytes = intdiv($prefix_len, 8);
        $remaining_bits = $prefix_len % 8;

        // Compare full bytes.
        if ($full_bytes > 0 && substr($packed, 0, $full_bytes) !== substr($packed_network, 0, $full_bytes)) {
            return false;
        }

        // Compare remaining bits in the partial byte.
        if ($remaining_bits > 0 && isset($packed[$full_bytes])) {
            $mask = chr(0xFF << (8 - $remaining_bits));
            if ((ord($packed[$full_bytes]) & ord($mask)) !== (ord($packed_network[$full_bytes]) & ord($mask))) {
                return false;
            }
        }

        return true;
    }

    /**
     * Apply a prefix-length mask to a packed IP address, zeroing host bits.
     */
    private function applyMask(string $packed, int $prefixLen): string
    {
        $byteCount = strlen($packed);
        $masked = '';
        $fullBytes = intdiv($prefixLen, 8);
        $remainingBits = $prefixLen % 8;

        for ($i = 0; $i < $byteCount; $i++) {
            if ($i < $fullBytes) {
                $masked .= $packed[$i];
            } elseif ($i === $fullBytes && $remainingBits > 0) {
                $maskByte = ord($packed[$i]) & (0xFF << (8 - $remainingBits));
                $masked .= chr($maskByte);
            } else {
                $masked .= chr(0);
            }
        }

        return $masked;
    }

    /**
     * Refresh the in-memory blocklist cache (force re-fetch on next isBlocked).
     */
    public function invalidateBlocklistCache(): void
    {
        $this->blocklistMem = [];
        $this->blocklistMemAge = [];
    }

    /**
     * Detect whether a request URI looks like a vulnerability probe.
     * Used by platform plugins to detect and report scanning attempts.
     */
    public static function isProbeUri(string $uri): bool
    {
        static $patterns = null;
        if ($patterns === null) {
            // P-M1: Tightened patterns — each must be a specific probe signature,
            // not a generic path segment that could match legitimate routes.
            $patterns = [
                // Version control
                '/.git/', '/.git/config', '/.svn/', '/.hg/',
                // Environment / credential files
                '/.env', '/.env.', '/.aws/', '/.ssh/',
                // Database admin tools (specific names, not /admin/)
                '/phpmyadmin/', '/pma/', '/myadmin/', '/adminer.php',
                '/administrator/index.php',
                // WordPress-specific probes
                '/wp-admin/', '/wp-content/', '/wp-includes/',
                '/xmlrpc.php', '/wp-login.php', '/wp-config.php',
                '/wp-json/', '/wp-cron.php',
                // Dependency manifests (not /config/ or /vendor/ alone)
                '/composer.json', '/composer.lock', '/package.json',
                '/package-lock.json', '/yarn.lock',
                // Backup / dump files
                '/backup.zip', '/backup.sql', '/backup.tar.gz',
                '/dump.sql', '/database.sql',
                // Server config / metadata
                '/.htaccess', '/.htpasswd', '/.DS_Store',
                // Web shells / RCE probes
                '/shell.php', '/eval-stdin.php', '/cmd.php',
                '/.well-known/security.txt',
                // Node.js
                '/node_modules/',
            ];
        }

        $lower = strtolower($uri);
        foreach ($patterns as $pattern) {
            if (str_contains($lower, $pattern)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Generate a random node ID with fallback.
     */
    private function generateNodeId(): string
    {
        try {
            return bin2hex(random_bytes(8));
        } catch (\Exception $e) {
            return bin2hex(uniqid('', true) . random_int(0, PHP_INT_MAX));
        }
    }
}
