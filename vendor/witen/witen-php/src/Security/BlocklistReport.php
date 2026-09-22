<?php

declare(strict_types=1);

namespace Witen\Security;

final class BlocklistReport
{
    /** Parse cached collector text without accepting malformed rules. */
    public static function networks(string $body): array
    {
        if (strlen($body) > 8388608) {
            throw new \InvalidArgumentException('Blocklist exceeds size limit.');
        }
        $networks = [];
        foreach (explode("\n", $body) as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }
            try {
                $network = NetworkAddress::normalize($line);
            } catch (\InvalidArgumentException) {
                continue;
            }
            $networks[$network] = true;
            if (count($networks) > 100000) {
                throw new \InvalidArgumentException('Blocklist exceeds entry limit.');
            }
        }
        return array_keys($networks);
    }

    public static function page(array $sources, string $query = '', int $page = 1, int $limit = 25): array
    {
        if ($page < 1 || $limit < 1 || $limit > 100 || count($sources) > 4) {
            throw new \InvalidArgumentException('Invalid blocklist page.');
        }
        $query = substr(trim($query), 0, 128);
        $rows = [];
        $installed = 0;
        foreach ($sources as $source => $data) {
            $networks = $data['networks'] ?? [];
            if (count($networks) > 100000) {
                throw new \InvalidArgumentException('Too many blocklist entries.');
            }
            if (($data['status'] ?? '') === 'current') {
                $installed += count($networks);
            }
            foreach ($networks as $network) {
                if ($query === '' || stripos($network . ' ' . $source, $query) !== false) {
                    $rows[] = ['network' => $network, 'source' => $source, 'status' => $data['status'],
                        'expires_at' => $data['expires_at'] ?? null];
                }
            }
        }
        $total = count($rows);
        $pages = max(1, (int) ceil($total / $limit));
        $page = min($page, $pages);
        return ['items' => array_slice($rows, ($page - 1) * $limit, $limit), 'total' => $total,
            'installed' => $installed, 'pages' => $pages, 'page' => $page, 'query' => $query];
    }
}
