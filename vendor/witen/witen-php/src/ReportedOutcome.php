<?php

declare(strict_types=1);

namespace Witen;

/** A request result. Firewall requests and ban durations are separate data. */
final class ReportedOutcome
{
    public static function observed(): array
    {
        return ['schema_version' => 'witen.outcome/v1', 'result' => 'observed'];
    }

    public static function denied(string $application): array
    {
        $outcome = ['schema_version' => 'witen.outcome/v1', 'result' => 'blocked', 'layer' => $application];
        self::validate($outcome);
        return $outcome;
    }

    public static function validate(array $outcome): void
    {
        if (array_diff(array_keys($outcome), ['schema_version', 'result', 'layer']) !== []
            || ($outcome['schema_version'] ?? null) !== 'witen.outcome/v1'
            || !in_array($outcome['result'] ?? null, ['observed', 'blocked', 'unknown'], true)
        ) {
            throw new \InvalidArgumentException('Invalid event outcome schema.');
        }
        $layer = $outcome['layer'] ?? '';
        if ($outcome['result'] === 'blocked') {
            if (!in_array($layer, ['wordpress', 'matomo', 'php', 'nextjs', 'joomla', 'nextcloud', 'sylius', 'nginx', 'apache'], true)) {
                throw new \InvalidArgumentException('Request denial must name its application.');
            }
        } elseif ($layer !== '') {
            throw new \InvalidArgumentException('An observation cannot claim an actuator.');
        }
    }

    public static function validateEvent(array $event): void
    {
        if (!isset($event['outcome'])) {
            return;
        }
        if (!is_array($event['outcome'])) {
            throw new \InvalidArgumentException('Event outcome must be an object.');
        }
        self::validate($event['outcome']);
        $source = match ($event['source'] ?? '') {
            'wordpress-plugin' => 'wordpress',
            'php-sdk' => 'php',
            'next' => 'nextjs',
            default => $event['source'] ?? '',
        };
        if ($event['outcome']['result'] === 'blocked' && $event['outcome']['layer'] !== $source) {
            throw new \InvalidArgumentException('Request outcome does not match its application source.');
        }
    }
}
