<?php

declare(strict_types=1);

namespace Witen;

/** Storage-independent delivery for platform queues. Never sleeps or changes transport. */
final class DeliveryBatch
{
    public const MAX_CALLS = 8;

    /** Keys identify queue records, not event IDs (one event may have several observations). */
    public static function run(array $records, callable $send, callable $failure, bool $receipts = false): array
    {
        $result = ['delivered' => [], 'discarded' => [], 'quarantined' => [], 'failure' => null, 'calls' => 0];
        $valid = [];
        $bytes = 0;
        foreach (array_slice($records, 0, 100, true) as $id => $record) {
            try {
                if (!is_array($record)) throw new \InvalidArgumentException('Invalid record');
                if ($receipts) {
                    $receipt = DecisionReceipt::fromArray($record);
                    $ip = str_starts_with($receipt->subject, 'ip:') ? substr($receipt->subject, 3) : null;
                } else {
                    ReportedOutcome::validateEvent($record);
                    $ip = $record['ip'] ?? null;
                }
                if (is_string($ip) && Security\NetworkAddress::isLocalMachine($ip)) {
                    $result['discarded'][] = $id;
                    continue;
                }
                $size = strlen(json_encode($record, JSON_THROW_ON_ERROR, 16));
                if ($size > 65536) throw new \InvalidArgumentException('Oversized record');
            } catch (\Throwable) {
                $result['quarantined'][$id] = 'invalid_record';
                continue;
            }
            if ($bytes + $size > 800000) break;
            $valid[$id] = $record;
            $bytes += $size;
        }
        $batches = $receipts ? array_map(static fn ($id): array => [$id => $valid[$id]], array_keys($valid)) : ($valid === [] ? [] : [$valid]);
        $started = hrtime(true);
        $limit = $receipts ? 100 : self::MAX_CALLS;
        while ($batches !== [] && $result['calls'] < $limit && hrtime(true) - $started < 10000000000) {
            $batch = array_shift($batches);
            $result['calls']++;
            try {
                $ok = $send(array_values($batch));
                $error = $ok ? null : $failure();
            } catch (\Throwable) {
                $ok = false;
                $error = ['kind' => 'unavailable', 'status' => null];
            }
            if ($ok) {
                array_push($result['delivered'], ...array_keys($batch));
                continue;
            }
            if (($error['kind'] ?? '') !== 'invalid_record') {
                $result['failure'] = $error;
                break;
            }
            if (count($batch) === 1) {
                $result['quarantined'][array_key_first($batch)] = 'http_' . (int) ($error['status'] ?? 0);
                continue;
            }
            // Only explicit payload rejections may be split. Timeouts and
            // authorization failures never trigger extra requests or deletion.
            $half = (int) ceil(count($batch) / 2);
            array_unshift($batches, array_slice($batch, 0, $half, true), array_slice($batch, $half, null, true));
        }
        if ($result['delivered'] === []) {
            foreach ($result['quarantined'] as $id => $reason) {
                if (str_starts_with($reason, 'http_')) {
                    unset($result['quarantined'][$id]);
                    $result['failure'] ??= ['kind' => 'configuration', 'status' => (int) substr($reason, 5)];
                }
            }
        }
        return $result;
    }
}
