<?php

declare(strict_types=1);

namespace Witen\Transport;

/**
 * WordPress HTTP API transport — uses wp_remote_get/wp_remote_post
 * instead of raw PHP file_get_contents.
 *
 * This is the recommended transport for WordPress plugins because it:
 * - Respects WordPress proxy settings
 * - Triggers pre_http_request / http_response filters
 * - Supports SSL verification management via WP constants
 * - Is testable via wp_remote_get/wp_remote_post mock filters
 */
class WordPressTransport implements TransportInterface, ResponseMetadata
{
    use TracksResponse;

    private string $baseUrl;
    private string $apiKey;
    private int $timeout;
    private ?string $lastError = null;

    public function __construct(
        string $baseUrl,
        string $apiKey = '',
        int $timeout = 5
    ) {
        $this->baseUrl = rtrim($baseUrl, '/');
        $this->apiKey = $apiKey;
        $this->timeout = $timeout;
    }

    public function getLastError(): ?string
    {
        return $this->lastError;
    }

    public function request(string $method, string $path, ?string $body = null, array $headers = []): string|false
    {
        $this->resetResponseMetadata();
        $this->lastError = null;
        $url = $this->baseUrl . $path;

        $hmacKey = isset($headers['X-Witen-HMAC-Key']) ? (string) $headers['X-Witen-HMAC-Key'] : '';
        unset($headers['X-Witen-HMAC-Key']);
        $reqHeaders = array_merge([
            'Accept' => 'application/json',
        ], $headers);

        if (!empty($this->apiKey)) {
            $reqHeaders['Authorization'] = 'Bearer ' . $this->apiKey;
        }

        $args = [
            'timeout' => $this->timeout,
            'redirection' => 0,
            'limit_response_size' => 5 * 1024 * 1024 + 1,
            'headers' => $reqHeaders,
        ];

        if ($body !== null) {
            $args['body'] = $body;
        }

        switch (strtoupper($method)) {
            case 'GET':
                $response = wp_remote_get($url, $args);
                break;
            case 'POST':
                $response = wp_remote_post($url, $args);
                break;
            default:
                $this->lastError = "Unsupported method: $method";
                return false;
        }

        if (is_wp_error($response)) {
            $this->lastError = method_exists($response, 'get_error_message')
                ? $response->get_error_message()
                : $response->message ?? 'Unknown error';
            return false;
        }

        $statusCode = wp_remote_retrieve_response_code($response);
        $this->lastStatusCode = (int) $statusCode;
        $retry = wp_remote_retrieve_header($response, 'retry-after');
        $this->retryAfter = is_string($retry) && $retry !== '' ? $retry : null;
        if ($statusCode < 200 || $statusCode >= 300) {
            $this->lastError = "HTTP $statusCode from $url";
            return false;
        }

        $body = wp_remote_retrieve_body($response);
        if (strlen($body) > 5 * 1024 * 1024) {
            $this->lastError = 'Response exceeded size limit';
            return false;
        }
        if ($hmacKey !== '') {
            $signature = (string) wp_remote_retrieve_header($response, 'x-witen-signature');
            $expected = hash_hmac('sha256', $body, $hmacKey);
            if ($signature === '' || !hash_equals($expected, $signature)) {
                $this->lastError = 'Blocklist integrity check failed';
                return false;
            }
        }
        return $body;
    }
}
