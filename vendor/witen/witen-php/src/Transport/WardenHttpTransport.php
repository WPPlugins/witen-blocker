<?php

declare(strict_types=1);

namespace Witen\Transport;

/** HTTP transport for Warden's bounded, non-administrative plugin API. */
class WardenHttpTransport extends HttpTransport
{
    /** @return array<string, mixed>|false */
    public function capabilities(): array|false
    {
        $body = $this->request('GET', '/v1/capabilities');
        if ($body === false) {
            return false;
        }
        $decoded = json_decode($body, true);
        return is_array($decoded) && ($decoded['schema_version'] ?? null) === '1.0' ? $decoded : false;
    }

    /** @param string[] $ips @return array<string, bool>|false */
    public function checkBlocked(array $ips): array|false
    {
        if ($ips === [] || count($ips) > 100) {
            return false;
        }
        foreach ($ips as $ip) {
            if (!is_string($ip) || filter_var($ip, FILTER_VALIDATE_IP) === false) {
                return false;
            }
        }
        $body = parent::request('POST', '/v1/check', json_encode(['ips' => array_values($ips)], JSON_UNESCAPED_SLASHES));
        if ($body === false) {
            return false;
        }
        $decoded = json_decode($body, true);
        if (!is_array($decoded) || !is_array($decoded['decisions'] ?? null)) {
            return false;
        }
        $result = [];
        foreach ($decoded['decisions'] as $decision) {
            if (!is_array($decision) || !is_string($decision['ip'] ?? null) || !is_bool($decision['blocked'] ?? null)) {
                return false;
            }
            $result[$decision['ip']] = $decision['blocked'];
        }
        return $result;
    }

    public function request(string $method, string $path, ?string $body = null, array $headers = []): string|false
    {
        $method = strtoupper($method);
        if ($method === 'POST' && $path === '/api/v1/events') {
            $path = '/v1/events';
        } elseif ($method === 'GET' && preg_match('#^/api/v1/blocklist(?:/[a-z]+)?$#', $path)) {
            $path = '/v1/blocklist';
        } elseif ($method === 'GET' && $path === '/api/v1/spam-blocklist') {
            $path = '/v1/spam-blocklist';
        } elseif ($method === 'POST' && $path === '/api/v1/inventory') {
            $path = '/v1/inventory';
        } elseif ($method === 'POST' && $path === '/api/v1/customer-plugins') {
            $path = '/v1/customer-plugins';
        }
        $allowed = [
            'GET /v1/blocklist', 'GET /v1/spam-blocklist', 'GET /v1/capabilities', 'GET /health',
            'POST /v1/events', 'POST /v1/check', 'GET /v1/receipts', 'POST /v1/receipts',
            'POST /v1/inventory', 'POST /v1/customer-plugins',
        ];
        if (!in_array($method . ' ' . $path, $allowed, true)) {
            return false;
        }
        return parent::request($method, $path, $body, $headers);
    }
}
