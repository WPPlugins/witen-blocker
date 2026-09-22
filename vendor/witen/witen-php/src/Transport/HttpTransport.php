<?php

declare(strict_types=1);

namespace Witen\Transport;

class HttpTransport implements TransportInterface, ResponseMetadata
{
    use TracksResponse;

    private string $baseUrl;
    private string $apiKey;
    private int $timeout;
    private ?\GuzzleHttp\ClientInterface $httpClient;

    /** @var string|null Last error message from native transport. */
    private ?string $lastError = null;

    public const MAX_RESPONSE_BYTES = 5 * 1024 * 1024; // 5 MB

    public function __construct(
        string $baseUrl,
        string $apiKey = '',
        int $timeout = 5,
        ?\GuzzleHttp\ClientInterface $httpClient = null
    ) {
        $this->baseUrl = rtrim($baseUrl, '/');
        $this->apiKey = $apiKey;
        $this->timeout = $timeout;
        $this->httpClient = $httpClient;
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

        if ($body !== null) {
            $reqHeaders['Content-Type'] = 'application/json';

            // PHP-L2: Gzip compression only for payloads > 4096 bytes.
            // Below this threshold, gzip overhead exceeds byte savings.
            if (strlen($body) > 4096 && function_exists('gzencode')) {
                $compressed = gzencode($body);
                if ($compressed !== false) {
                    $body = $compressed;
                    $reqHeaders['Content-Encoding'] = 'gzip';
                }
            }
        }

        if ($this->httpClient) {
            return $this->guzzleRequest($method, $url, $body, $reqHeaders, $hmacKey);
        }

        return $this->nativeRequest($method, $url, $body, $reqHeaders, $hmacKey);
    }

    /**
     * Send a request via Guzzle.
     *
     * Redirects are disabled because the Authorization header would be
     * forwarded to the redirect target, leaking the API key beyond the
     * trusted collector. Collectors must use explicit URLs without
     * redirect-based routing for auth-bearing requests.
     */
    private function guzzleRequest(string $method, string $url, ?string $body, array $headers, string $hmacKey): string|false
    {
        try {
            $options = [
                'headers' => $headers,
                'timeout' => $this->timeout,
                'connect_timeout' => $this->timeout,
                'http_errors' => false,
                'decode_content' => true,
                'stream' => true,
                'allow_redirects' => false,
            ];
            if ($body !== null) {
                $options['body'] = $body;
            }

            $response = $this->httpClient->request($method, $url, $options);
            $statusCode = $response->getStatusCode();
            $this->lastStatusCode = $statusCode;
            $this->retryAfter = $response->getHeaderLine('Retry-After') ?: null;

            if ($statusCode >= 200 && $statusCode < 300) {
                $responseBody = $response->getBody();
                $content = '';
                $maxBytes = self::MAX_RESPONSE_BYTES;

                while (!$responseBody->eof()) {
                    $chunk = $responseBody->read(8192);
                    $content .= $chunk;
                    if (strlen($content) > $maxBytes) {
                        $responseBody->close();
                        $this->lastError = 'Response exceeded ' . $maxBytes . ' byte limit';
                        return false;
                    }
                }
                $responseBody->close();

                if (!$this->verifySignature($content, $response->getHeaderLine('X-Witen-Signature'), $hmacKey)) {
                    return false;
                }

                return $content;
            }

            $this->lastError = "HTTP $statusCode from $url";
            return false;
        } catch (\Throwable $e) {
            $this->lastError = $e->getMessage();
            return false;
        }
    }

    /**
     * Send a request via PHP's native HTTP wrapper (fopen/fread).
     *
     * Redirects are disabled because the Authorization header would be
     * forwarded to the redirect target, leaking the API key beyond the
     * trusted collector. Collectors must use explicit URLs without
     * redirect-based routing for auth-bearing requests.
     */
    private function nativeRequest(string $method, string $url, ?string $body, array $headers, string $hmacKey): string|false
    {
        $this->lastError = null;
        $headerLines = [];
        foreach ($headers as $key => $value) {
            $headerLines[] = "$key: $value";
        }

        $opts = [
            'http' => [
                'method' => $method,
                'header' => implode("\r\n", $headerLines),
                'timeout' => $this->timeout,
                'ignore_errors' => true,
                'max_redirects' => 0,
            ],
        ];

        if ($body !== null) {
            $opts['http']['content'] = $body;
        }

        $prevTimeout = ini_set('default_socket_timeout', (string) $this->timeout);
        $context = stream_context_create($opts);

        set_error_handler(function ($severity, $message) {
            $this->lastError = $message;
        });

        $content = '';
        $statusCode = 0;
        $signature = '';
        $handle = null;

        try {
            $handle = fopen($url, 'rb', false, $context);
            if ($handle === false) {
                return false;
            }

            $meta = stream_get_meta_data($handle);
            $wrapperData = $meta['wrapper_data'] ?? [];

            foreach ($wrapperData as $headerLine) {
                if (preg_match('#^HTTP/\d\.\d\s+(\d{3})#', (string) $headerLine, $m)) {
                    $statusCode = (int) $m[1];
                    break;
                }
            }
            foreach ($wrapperData as $headerLine) {
                if (stripos((string) $headerLine, 'Retry-After:') === 0) {
                    $this->retryAfter = trim(substr((string) $headerLine, 12));
                }
                if (stripos((string) $headerLine, 'X-Witen-Signature:') === 0) {
                    $signature = trim(substr((string) $headerLine, strlen('X-Witen-Signature:')));
                }
            }

            $this->lastStatusCode = $statusCode ?: null;
            $maxBytes = self::MAX_RESPONSE_BYTES;
            while (!feof($handle)) {
                $chunk = fread($handle, 8192);
                if ($chunk === false) {
                    $this->lastError = 'Read failed from ' . $url;
                    return false;
                }
                $content .= $chunk;
                if (strlen($content) > $maxBytes) {
                    $this->lastError = 'Response exceeded ' . $maxBytes . ' byte limit';
                    return false;
                }
            }
        } finally {
            if ($handle !== null && is_resource($handle)) {
                fclose($handle);
            }
            restore_error_handler();
            if ($prevTimeout !== false) {
                ini_set('default_socket_timeout', (string) $prevTimeout);
            }
        }

        if ($statusCode < 200 || $statusCode >= 300) {
            $this->lastError = "HTTP $statusCode from $url";
            return false;
        }

        return $this->verifySignature($content, $signature, $hmacKey) ? $content : false;
    }

    private function verifySignature(string $body, string $signature, string $hmacKey): bool
    {
        if ($hmacKey === '') {
            return true;
        }
        $expected = hash_hmac('sha256', $body, $hmacKey);
        if ($signature === '' || !hash_equals($expected, $signature)) {
            $this->lastError = 'Blocklist integrity check failed';
            return false;
        }
        return true;
    }
}
