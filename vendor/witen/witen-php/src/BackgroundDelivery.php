<?php

declare(strict_types=1);

namespace Witen;

use Witen\Transport\TransportInterface;

/** Queue on the request path; transport calls happen only through explicit flush methods. */
final class BackgroundDelivery
{
    public function __construct(
        private readonly EventQueue $events,
        private readonly EventQueue $receipts,
        private readonly TransportInterface $transport,
        private readonly array $source,
        private readonly bool $warden = false,
        private readonly ?\Closure $clock = null
    ) {
    }

    /**
     * Queue an event for background delivery.
     *
     * Any category is accepted. Categories missing from the Collector's
     * contract (see EventCategories) are stored but never scored or published.
     */
    public function enqueue(array $event): bool
    {
        ReportedOutcome::validateEvent($event);
        if (is_string($event['ip'] ?? null) && Security\NetworkAddress::isLocalMachine($event['ip'])) {
            return true;
        }
        $event['event_id'] ??= bin2hex(random_bytes(16));
        return $this->events->enqueue($event);
    }

    public function enqueueReceipt(DecisionReceipt $receipt): bool
    {
        if (Security\NetworkAddress::isLocalMachine(substr($receipt->subject, 3))) {
            return true;
        }
        return $this->receipts->enqueue($receipt->toArray());
    }

    public function flushEvents(): bool
    {
        return $this->flush($this->events, false);
    }

    public function flushReceipts(): bool
    {
        return $this->flush($this->receipts, true);
    }

    private function now(): int
    {
        return $this->clock !== null ? ($this->clock)() : time();
    }

    private function flush(EventQueue $queue, bool $receipts): bool
    {
        return $queue->deliverExclusively(function () use ($queue, $receipts): bool {
            $health = $queue->health();
            if (!($health['available'] ?? false)) return false;
            if ($health['depth'] === 0) return true;
            if (!DeliveryPolicy::ready($health['delivery'], $this->now())) return false;
            $records = [];
            foreach ($queue->pending(100) as $item) $records[$item['id']] = $item['event'];
            $result = DeliveryBatch::run($records, function (array $records) use ($receipts): bool {
                $path = $receipts ? 'receipts' : 'events';
                $payload = $receipts ? $records[0] : ['source' => $this->source, 'events' => $records];
                $response = $this->transport->request('POST', ($this->warden ? '/v1/' : '/api/v1/') . $path, json_encode($payload, JSON_THROW_ON_ERROR));
                if ($response === false) return false;
                if (!$this->warden || $receipts) return true;
                if (strlen($response) > 65536) return false;
                $ack = json_decode($response, true, 8);
                return is_array($ack) && ($ack['status'] ?? '') === 'ok'
                    && ($ack['acknowledgement'] ?? '') === 'durable'
                    && in_array($ack['accepted'] ?? null, [count($records), (string) count($records)], true);
            }, fn (): array => DeliveryPolicy::failure($this->transport), $receipts);
            if (!$queue->completeDelivery($result, $this->now())) return false;
            return $result['failure'] === null && $result['quarantined'] === [];
        });
    }
}
