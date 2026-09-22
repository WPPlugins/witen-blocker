<?php

declare(strict_types=1);

namespace Witen;

final class DecisionReceipt
{
    public function __construct(
        public readonly string $id,
        public readonly string $wardenId,
        public readonly string $subject,
        public readonly string $action,
        public readonly string $scope,
        public readonly string $explanation,
        public readonly float $confidence,
        public readonly int $evidenceCount,
        public readonly string $state,
        public readonly int $startsAt,
        public readonly int $expiresAt,
        public readonly int $updatedAt,
        public readonly string $actuator = 'php-sdk',
    ) {
        $this->validate();
    }

    public static function block(
        string $integrationId,
        string $ip,
        string $scope,
        string $explanation,
        int $durationSeconds = 300,
        int $evidenceCount = 1,
        string $actuator = 'php-sdk',
        ?int $now = null,
    ): self {
        $now ??= time();
        $id = 'block-' . substr(hash('sha256', $integrationId . "\0" . $ip . "\0" . $now), 0, 24);
        return new self($id, $integrationId, 'ip:' . $ip, 'block', $scope, $explanation, 1.0, $evidenceCount, 'applied', $now, $now + max(1, $durationSeconds), $now, $actuator);
    }

    /** @param array<string, mixed> $payload */
    public static function fromArray(array $payload): self
    {
        if (($payload['schema_version'] ?? '') !== 'witen.receipt/v1') {
            throw new \InvalidArgumentException('Receipt schema is invalid');
        }
        return new self(
            (string) ($payload['id'] ?? ''), (string) ($payload['warden_id'] ?? ''),
            (string) ($payload['subject'] ?? ''), (string) ($payload['action'] ?? ''),
            (string) ($payload['scope'] ?? ''), (string) ($payload['explanation'] ?? ''),
            (float) ($payload['confidence'] ?? -1), (int) ($payload['evidence_count'] ?? -1),
            (string) ($payload['state'] ?? ''), (int) ($payload['starts_at'] ?? 0),
            (int) ($payload['expires_at'] ?? 0), (int) ($payload['updated_at'] ?? 0),
            (string) ($payload['actuator'] ?? 'php-sdk'),
        );
    }

    /** @return array<string, int|float|string> */
    public function toArray(): array
    {
        return [
            'schema_version' => 'witen.receipt/v1', 'id' => $this->id,
            'warden_id' => $this->wardenId, 'subject' => $this->subject,
            'action' => $this->action, 'scope' => $this->scope,
            'explanation' => $this->explanation, 'confidence' => $this->confidence,
            'evidence_count' => $this->evidenceCount, 'actuator' => $this->actuator,
            'state' => $this->state, 'starts_at' => $this->startsAt,
            'expires_at' => $this->expiresAt, 'updated_at' => $this->updatedAt,
        ];
    }

    private function validate(): void
    {
        $subjectIp = str_starts_with($this->subject, 'ip:') ? substr($this->subject, 3) : '';
        if ($this->id === '' || strlen($this->id) > 128 || !preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/D', $this->wardenId)
            || !preg_match('/^[A-Za-z0-9._-]+$/D', $this->id) || filter_var($subjectIp, FILTER_VALIDATE_IP) === false) {
            throw new \InvalidArgumentException('Receipt identity is invalid');
        }
        if (!in_array($this->action, ['observe', 'throttle', 'challenge', 'block', 'allow'], true)
            || !in_array($this->state, ['pending', 'applied', 'failed', 'rolled_back', 'expired'], true)
            || $this->scope === '' || $this->explanation === '' || $this->confidence < 0 || $this->confidence > 1
            || $this->evidenceCount < 0 || $this->startsAt <= 0 || $this->expiresAt < $this->startsAt || $this->updatedAt < $this->startsAt
        ) {
            throw new \InvalidArgumentException('Receipt lifecycle is invalid');
        }
    }
}
