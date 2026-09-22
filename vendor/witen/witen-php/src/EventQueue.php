<?php

declare(strict_types=1);

namespace Witen;

/** Durable queue with bounded storage and atomic delivery accounting. */
final class EventQueue
{
    private const MAX_BYTES = 8388608;

    public function __construct(private readonly string $path, private readonly int $maximum = 5000)
    {
        if ($maximum < 1 || $maximum > 100000) {
            throw new \InvalidArgumentException('Event queue maximum is invalid');
        }
    }

    public function enqueue(array $event, ?int $now = null): bool
    {
        try {
            $encoded = json_encode($event, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES, 16);
        } catch (\Throwable) {
            return false;
        }
        if (strlen($encoded) > 65536 || ($now !== null && $now < 0)) {
            return false;
        }
        return $this->mutate(function (array &$items, array &$stats) use ($event, $now): bool {
            if (count($items) >= $this->maximum || strlen(json_encode($items, JSON_THROW_ON_ERROR)) + strlen(json_encode($event, JSON_THROW_ON_ERROR)) + 128 > 6 * 1024 * 1024) {
                $stats['dropped_total'] = self::increment($stats['dropped_total'], 1);
                return false;
            }
            $created = $now ?? time();
            if ($created < 0) {
                return false;
            }
            do {
                $id = bin2hex(random_bytes(16));
            } while (isset($items[$id]));
            $items[$id] = ['id' => $id, 'created_at' => $created, 'event' => $event];
            $stats['enqueued_total'] = self::increment($stats['enqueued_total'], 1);
            $stats['started_at'] ??= $created;
            return true;
        });
    }

    /** @return list<array{id:string,created_at:int,event:array}> */
    public function pending(int $limit = 100): array
    {
        try {
            $items = $this->load()['items'];
            uasort($items, static fn (array $a, array $b): int => $a['created_at'] <=> $b['created_at']);
            return array_values(array_slice($items, 0, max(1, min(100, $limit)), true));
        } catch (\Throwable) {
            return [];
        }
    }

    /** Clearing a queue is not successful delivery. Set delivered only after transport success. */
    public function acknowledge(array $ids, bool $delivered = false): bool
    {
        if (count($ids) > 100) {
            return false;
        }
        foreach ($ids as $id) {
            if (!is_string($id) || !preg_match('/^[a-f0-9]{32}$/D', $id)) {
                return false;
            }
        }
        return $this->mutate(function (array &$items, array &$stats) use ($ids, $delivered): bool {
            $removed = 0;
            foreach (array_unique($ids) as $id) {
                if (isset($items[$id])) {
                    unset($items[$id]);
                    $removed++;
                }
            }
            $counter = $delivered ? 'sent_total' : 'discarded_total';
            $stats[$counter] = self::increment($stats[$counter], $removed);
            if ($removed > 0) {
                $stats['started_at'] ??= time();
            }
            if ($delivered && $removed > 0) {
                $stats['last_sent_at'] = time();
            }
            return true;
        });
    }

    /** Read-only snapshot. Unknown/corrupt state is never reported as a healthy empty queue. */
    public function health(?int $now = null): array
    {
        try {
            $state = $this->load();
            $oldest = $state['items'] === [] ? null : min(array_column($state['items'], 'created_at'));
            return $state['stats'] + [
                'available' => true, 'depth' => count($state['items']), 'capacity' => $this->maximum,
                'oldest_age_sec' => $oldest === null ? 0 : max(0, ($now ?? time()) - $oldest),
                'bytes' => strlen(json_encode($state, JSON_THROW_ON_ERROR)),
                'quarantined' => count($state['quarantine']), 'delivery' => $state['delivery'],
            ];
        } catch (\Throwable) {
            return ['available' => false];
        }
    }

    /** Atomically apply delivery results; concurrent enqueues retain their records. */
    public function completeDelivery(array $result, int $now): bool
    {
        return $this->mutate(function (array &$items, array &$stats, array &$state) use ($result, $now): bool {
            foreach (['delivered' => 'sent_total', 'discarded' => 'discarded_total'] as $kind => $counter) {
                foreach ($result[$kind] as $id) {
                    if (isset($items[$id])) {
                        unset($items[$id]);
                        $stats[$counter] = self::increment($stats[$counter], 1);
                        if ($kind === 'delivered') $stats['last_sent_at'] = $now;
                    }
                }
            }
            foreach ($result['quarantined'] as $id => $reason) {
                if (!isset($items[$id])) continue;
                $state['quarantine'][$id] = $items[$id] + ['reason' => $reason, 'quarantined_at' => $now];
                unset($items[$id]);
                $stats['quarantined_total'] = self::increment($stats['quarantined_total'], 1);
            }
            while (count($state['quarantine']) > 100 || strlen(json_encode($state['quarantine'], JSON_THROW_ON_ERROR)) > 1048576) {
                array_shift($state['quarantine']);
                $stats['quarantine_evicted_total'] = self::increment($stats['quarantine_evicted_total'], 1);
            }
            $state['delivery'] = $result['failure'] === null ? [] : DeliveryPolicy::failed($state['delivery'], $result['failure'], $now);
            return true;
        });
    }

    /** One background sender per queue, without blocking request-path enqueues. */
    public function deliverExclusively(callable $deliver): bool
    {
        $path = $this->path . '.delivery-lock';
        if (is_link($path)) return false;
        $directory = dirname($path);
        if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) return false;
        $lock = @fopen($path, 'c+b');
        if ($lock === false) return false;
        try {
            if (!@chmod($path, 0600) || !flock($lock, LOCK_EX | LOCK_NB)) return false;
            return $deliver();
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private function mutate(callable $callback): bool
    {
        $directory = dirname($this->path);
        if (is_link($this->path) || is_link($this->path . '.lock')) {
            return false;
        }
        if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
            return false;
        }
        $lock = @fopen($this->path . '.lock', 'c+b');
        if ($lock === false) {
            return false;
        }
        try {
            if (!@chmod($this->path . '.lock', 0600) || !flock($lock, LOCK_EX)) {
                return false;
            }
            $state = $this->load();
            $result = $callback($state['items'], $state['stats'], $state);
            $json = json_encode($state, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
            if (strlen($json) > self::MAX_BYTES) {
                return false;
            }
            $temporary = tempnam($directory, '.witen-events-');
            if ($temporary === false) {
                return false;
            }
            try {
                if (!chmod($temporary, 0600) || file_put_contents($temporary, $json) !== strlen($json) || !rename($temporary, $this->path)) {
                    return false;
                }
            } finally {
                if (is_file($temporary)) {
                    unlink($temporary);
                }
            }
            return $result;
        } catch (\Throwable) {
            return false;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private static function increment(int $value, int $amount): int
    {
        if ($amount > PHP_INT_MAX - $value) {
            throw new \RuntimeException('Queue counter overflow');
        }
        return $value + $amount;
    }

    private function load(): array
    {
        $stats = ['enqueued_total' => 0, 'sent_total' => 0, 'dropped_total' => 0, 'discarded_total' => 0, 'quarantined_total' => 0, 'quarantine_evicted_total' => 0, 'started_at' => null, 'last_sent_at' => null];
        if (is_link($this->path)) {
            throw new \RuntimeException('Symlinked event queue');
        }
        if (!file_exists($this->path)) {
            return ['schema' => 'witen.event-queue/v1', 'items' => [], 'stats' => $stats, 'delivery' => [], 'quarantine' => []];
        }
        $handle = @fopen($this->path, 'rb');
        if ($handle === false) {
            throw new \RuntimeException('Unreadable event queue');
        }
        try {
            $json = stream_get_contents($handle, self::MAX_BYTES + 1);
        } finally {
            fclose($handle);
        }
        if ($json === false || strlen($json) > self::MAX_BYTES) {
            throw new \RuntimeException('Event queue exceeds size limit');
        }
        $state = json_decode($json, true, 32, JSON_THROW_ON_ERROR);
        if (!is_array($state) || ($state['schema'] ?? '') !== 'witen.event-queue/v1' || !is_array($state['items'] ?? null) || count($state['items']) > 100000) {
            throw new \RuntimeException('Invalid event queue schema');
        }
        foreach ($state['items'] as $id => $item) {
            if (
                !preg_match('/^[a-f0-9]{32}$/D', (string) $id) || !is_array($item) || ($item['id'] ?? null) !== $id
                || !is_int($item['created_at'] ?? null) || $item['created_at'] < 0 || !is_array($item['event'] ?? null)
            ) {
                throw new \RuntimeException('Invalid queued event');
            }
        }
        if (array_key_exists('stats', $state)) {
            if (!is_array($state['stats'])) {
                throw new \RuntimeException('Invalid queue statistics');
            }
            foreach ($stats as $key => $default) {
                $value = array_key_exists($key, $state['stats']) ? $state['stats'][$key] : $default;
                if (!(($value === null && $default === null) || (is_int($value) && $value >= 0))) {
                    throw new \RuntimeException('Invalid queue counter');
                }
                $stats[$key] = $value;
            }
        }
        $delivery = $state['delivery'] ?? [];
        $quarantine = $state['quarantine'] ?? [];
        if (!is_array($delivery) || !is_array($quarantine) || count($quarantine) > 100) {
            throw new \RuntimeException('Invalid queue delivery state');
        }
        if ($delivery !== [] && (
            !is_int($delivery['attempts'] ?? null) || $delivery['attempts'] < 1 || $delivery['attempts'] > 32
            || !is_int($delivery['next_attempt_at'] ?? null) || $delivery['next_attempt_at'] < 0
            || !is_int($delivery['last_failure_at'] ?? null) || $delivery['last_failure_at'] < 0
            || !in_array($delivery['kind'] ?? null, ['authorization', 'configuration', 'invalid_record', 'rate_limited', 'unavailable'], true)
            || !(($delivery['status'] ?? null) === null || (is_int($delivery['status']) && $delivery['status'] >= 100 && $delivery['status'] <= 599))
        )) throw new \RuntimeException('Invalid queue retry state');
        return ['schema' => 'witen.event-queue/v1', 'items' => $state['items'], 'stats' => $stats, 'delivery' => $delivery, 'quarantine' => $quarantine];
    }
}
