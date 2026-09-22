<?php

declare(strict_types=1);

namespace Witen;

use Witen\Security\BotCatalog;
use Witen\Security\MalwareCatalog;
use Witen\Security\ThreatNetworkCatalog;

final class CollectorSynchronizer
{
    public function __construct(
        private readonly Client $client,
        private readonly ?BotCatalog $bots = null,
        private readonly ?MalwareCatalog $malware = null,
        private readonly ?ThreatNetworkCatalog $threats = null
    ) {
    }

    public function sync(bool $heartbeat = true): array
    {
        $operations = [];
        $warden = $this->client->usesWardenTransport();
        $operations['events'] = $this->operation(fn(): bool => $this->client->flushEvents());
        $operations['receipts'] = $this->operation(fn(): bool => $this->client->syncDecisionReceipts());
        if ($this->bots !== null && !$warden) {
            $operations['bots'] = $this->operation(function (): int {
                $payload = $this->client->fetchBotData();
                if (!is_array($payload)) {
                    throw new \RuntimeException('Bot catalog unavailable.');
                }
                return $this->bots->install($payload);
            });
        }
        if ($this->malware !== null && !$warden) {
            $operations['malware'] = $this->operation(function (): int {
                $document = $this->client->fetchMalwareCatalog();
                if (!is_string($document)) {
                    throw new \RuntimeException('Malware catalog unavailable.');
                }
                return $this->malware->install($document);
            });
        }
        if ($this->threats !== null && !$warden) {
            $operations['tor'] = $this->operation(function (): int {
                $payload = $this->client->fetchOutboundBadIPs('tor', 10000);
                if (!is_array($payload)) {
                    throw new \RuntimeException('Tor catalog unavailable.');
                }
                return $this->threats->install('tor', $payload);
            });
        }
        if ($heartbeat) {
            $operations['heartbeat'] = $this->operation(fn(): bool => $this->client->submitHeartbeat());
        }
        $ok = true;
        foreach ($operations as $result) {
            if (!$result['ok']) {
                $ok = false;
                break;
            }
        }
        return ['schema_version' => 'witen.collector-sync/v1', 'status' => $ok ? 'ok' : 'degraded', 'operations' => $operations];
    }

    private function operation(callable $callback): array
    {
        try {
            $value = $callback();
            if ($value === false) {
                throw new \RuntimeException($this->client->getLastError() ?? 'Collector operation failed.');
            }
            return ['ok' => true, 'value' => $value];
        } catch (\Throwable $exception) {
            return ['ok' => false, 'error' => substr($exception->getMessage(), 0, 500)];
        }
    }
}
