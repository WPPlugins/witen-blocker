<?php

declare(strict_types=1);

namespace Witen;

final class ReceiptQueue
{
    public function __construct(private readonly string $path, private readonly int $maximum = 5000)
    {
        if ($maximum < 1) {
            throw new \InvalidArgumentException('Receipt queue maximum must be positive');
        }
    }

    public function enqueue(DecisionReceipt $receipt): bool
    {
        return $this->mutate(function (array &$items) use ($receipt): bool {
            $payload = $receipt->toArray();
            $id = $receipt->id;
            if (!isset($items[$id]) && count($items) >= $this->maximum) {
                return false;
            }
            if (isset($items[$id]) && (int) ($items[$id]['updated_at'] ?? 0) > $receipt->updatedAt) {
                return true;
            }
            $items[$id] = $payload;
            return true;
        });
    }

    /** @return list<array<string, mixed>> */
    public function pending(int $limit = 100): array
    {
        $pending = $this->read(function (array $items) use ($limit): array {
            uasort($items, static fn(array $a, array $b): int => ((int) ($a['updated_at'] ?? 0)) <=> ((int) ($b['updated_at'] ?? 0)));
            return array_values(array_slice($items, 0, max(1, min(100, $limit)), true));
        });
        return is_array($pending) ? $pending : [];
    }

    /** @return array{available:bool,depth:int,capacity:int,oldest_age_sec:int} */
    public function health(?int $now = null): array
    {
        $now ??= time();
        $health = $this->read(function (array $items) use ($now): array {
            $oldest = null;
            foreach ($items as $item) {
                $updatedAt = (int) ($item['updated_at'] ?? 0);
                if ($updatedAt > 0 && ($oldest === null || $updatedAt < $oldest)) {
                    $oldest = $updatedAt;
                }
            }
            return [
                'available' => true,
                'depth' => count($items),
                'capacity' => $this->maximum,
                'oldest_age_sec' => $oldest === null ? 0 : max(0, $now - $oldest),
            ];
        });
        return is_array($health) ? $health : [
            'available' => false,
            'depth' => 0,
            'capacity' => $this->maximum,
            'oldest_age_sec' => 0,
        ];
    }

    public function acknowledge(string $id, int $updatedAt): bool
    {
        return $this->mutate(function (array &$items) use ($id, $updatedAt): bool {
            if (isset($items[$id]) && (int) ($items[$id]['updated_at'] ?? 0) === $updatedAt) {
                unset($items[$id]);
            }
            return true;
        });
    }

    /** @param callable(array<string, array<string, mixed>>&): bool $callback */
    private function mutate(callable $callback): bool
    {
        $directory = dirname($this->path);
        if (!is_dir($directory) && !@mkdir($directory, 0750, true) && !is_dir($directory)) {
            return false;
        }
        $lock = @fopen($this->path . '.lock', 'c+b');
        if ($lock === false || !flock($lock, LOCK_EX)) {
            if (is_resource($lock)) fclose($lock);
            return false;
        }
        try {
            $items = $this->load();
            if (!$callback($items)) return false;
            $json = json_encode(['schema' => 'witen.receipt-queue/v1', 'items' => $items], JSON_UNESCAPED_SLASHES);
            if ($json === false) return false;
            $temporary = $this->path . '.' . bin2hex(random_bytes(6)) . '.tmp';
            if (file_put_contents($temporary, $json, LOCK_EX) === false || !@chmod($temporary, 0600) || !@rename($temporary, $this->path)) {
                @unlink($temporary);
                return false;
            }
            return true;
        } catch (\Throwable) {
            return false;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** @template T @param callable(array<string, array<string, mixed>>): T $callback @return T|null */
    private function read(callable $callback): mixed
    {
        $lock = @fopen($this->path . '.lock', 'c+b');
        if ($lock === false || !flock($lock, LOCK_SH)) {
            if (is_resource($lock)) fclose($lock);
            return null;
        }
        try {
            return $callback($this->load());
        } catch (\Throwable) {
            return null;
        }
        finally { flock($lock, LOCK_UN); fclose($lock); }
    }

    /** @return array<string, array<string, mixed>> */
    private function load(): array
    {
        if (!is_file($this->path)) return [];
        $contents = @file_get_contents($this->path);
        if ($contents === false) {
            throw new \RuntimeException('Unreadable receipt queue');
        }
        $decoded = json_decode($contents, true, 32, JSON_THROW_ON_ERROR);
        if (!is_array($decoded) || ($decoded['schema'] ?? '') !== 'witen.receipt-queue/v1' || !is_array($decoded['items'] ?? null)) {
            throw new \RuntimeException('Invalid receipt queue schema');
        }
        foreach ($decoded['items'] as $id => $item) {
            if (!is_string($id) || !is_array($item) || ($item['id'] ?? null) !== $id) {
                throw new \RuntimeException('Invalid queued receipt');
            }
            try {
                DecisionReceipt::fromArray($item);
            } catch (\Throwable $exception) {
                throw new \RuntimeException('Invalid queued receipt', 0, $exception);
            }
        }
        return $decoded['items'];
    }
}
