<?php

declare(strict_types=1);

namespace Witen\Transport;

class SocketTransport implements TransportInterface, ResponseMetadata
{
    use TracksResponse;

    public const DEFAULT_SOCKET_PATH = '/run/witen/warden-ingest.sock';

    private string $socketPath;
    private string $apiKey;
    private string $credentialFile;
    private ?string $lastError = null;

    public function __construct(string $socketPath = self::DEFAULT_SOCKET_PATH, string $apiKey = '', string $credentialFile = '')
    {
        $this->socketPath = $socketPath;
        $this->apiKey = $apiKey;
        $this->credentialFile = $credentialFile;
    }

    public function getLastError(): ?string
    {
        return $this->lastError;
    }

    /** @return array<string, mixed>|false */
    public function capabilities(): array|false
    {
        $body = $this->request('GET', '/v1/capabilities');
        if ($body === false) {
            return false;
        }
        $decoded = json_decode($body, true);
        if (!is_array($decoded) || ($decoded['schema_version'] ?? null) !== '1.0') {
            $this->lastError = 'Malformed Warden capabilities response';
            return false;
        }
        return $decoded;
    }

    /** @param string[] $ips @return array<string, bool>|false */
    public function checkBlocked(array $ips): array|false
    {
        if ($ips === [] || count($ips) > 100) {
            $this->lastError = 'Warden decision batch must contain 1 to 100 IPs';
            return false;
        }
        foreach ($ips as $ip) {
            if (!is_string($ip) || filter_var($ip, FILTER_VALIDATE_IP) === false) {
                $this->lastError = 'Warden decision batch contains an invalid IP';
                return false;
            }
        }
        $json = json_encode(['ips' => array_values($ips)], JSON_UNESCAPED_SLASHES);
        if ($json === false) {
            $this->lastError = 'Unable to encode Warden decision batch';
            return false;
        }
        $body = $this->request('POST', '/v1/check', $json);
        if ($body === false) {
            return false;
        }
        $decoded = json_decode($body, true);
        if (!is_array($decoded) || !isset($decoded['decisions']) || !is_array($decoded['decisions'])) {
            $this->lastError = 'Malformed Warden decision response';
            return false;
        }
        $result = [];
        foreach ($decoded['decisions'] as $decision) {
            if (!is_array($decision) || !is_string($decision['ip'] ?? null) || !is_bool($decision['blocked'] ?? null)) {
                $this->lastError = 'Malformed Warden decision response';
                return false;
            }
            $result[$decision['ip']] = $decision['blocked'];
        }
        return $result;
    }

    public function request(string $method, string $path, ?string $body = null, array $headers = []): string|false
    {
        $this->resetResponseMetadata();
        $this->lastError = null;

        // Whitelist allowed HTTP methods.
        $allowed_methods = ['GET', 'POST', 'PUT', 'DELETE'];
        if (!in_array(strtoupper($method), $allowed_methods, true)) {
            $this->lastError = 'Invalid HTTP method: ' . $method;
            return false;
        }

        $path = $this->wardenPath($method, $path);
        if ($path === null) {
            return false;
        }

        if (strpbrk($path, "\r\n") !== false) {
            $this->lastError = 'Invalid request path: contains CR or LF';
            return false;
        }
        foreach ($headers as $key => $value) {
            if (!is_string($key) || strpbrk($key, "\r\n") !== false) {
                $this->lastError = 'Invalid header name: contains CR or LF';
                return false;
            }
            if (!is_string($value) || strpbrk($value, "\r\n") !== false) {
                $this->lastError = 'Invalid header value: contains CR or LF';
                return false;
            }
        }

        // Reload the file for each background operation so an atomic credential
        // rotation takes effect without restarting PHP workers.
        $credential = $this->apiKey;
        if ($this->credentialFile !== '') {
            try {
                $credential = LocalSocketCredential::read($this->credentialFile);
            } catch (\RuntimeException $error) {
                $this->lastError = $error->getMessage();
                return false;
            }
        }
        if (strpbrk($credential, "\r\n") !== false) {
            $this->lastError = 'Invalid socket credential';
            return false;
        }
        if ($credential !== '') {
            foreach (array_keys($headers) as $key) {
                if (strcasecmp($key, 'Authorization') === 0) {
                    $this->lastError = 'Socket caller authorization cannot be overridden';
                    return false;
                }
            }
            $headers['Authorization'] = 'Bearer ' . $credential;
        }

        $errno = 0;
        $errstr = '';

        $deadline = microtime(true) + 5;
        $socket = @stream_socket_client('unix://' . $this->socketPath, $errno, $errstr, 1);
        if (!$socket) {
            $this->lastError = "Socket connect failed: [$errno] $errstr";
            return false;
        }

        // Set read timeout to prevent indefinite blocking.
        stream_set_timeout($socket, 5);

        $bodyStr = $body !== null ? $body : '';
        $request = "$method $path HTTP/1.0\r\n";
        $request .= "Host: localhost\r\n";

        if ($body !== null) {
            $request .= "Content-Type: application/json\r\n";
            $request .= "Content-Length: " . strlen($bodyStr) . "\r\n";
        }

        foreach ($headers as $key => $value) {
            $request .= "$key: $value\r\n";
        }

        $request .= "Connection: close\r\n\r\n";
        $request .= $bodyStr;

        $offset = 0;
        while ($offset < strlen($request)) {
            if (!$this->setRemainingTimeout($socket, $deadline)) {
                fclose($socket);
                $this->lastError = 'Socket request deadline exceeded';
                return false;
            }
            $written = fwrite($socket, substr($request, $offset));
            if ($written === false || $written === 0) {
                fclose($socket);
                $this->lastError = 'Socket write failed';
                return false;
            }
            $offset += $written;
            if (stream_get_meta_data($socket)['timed_out']) {
                fclose($socket);
                $this->lastError = 'Socket write timed out';
                return false;
            }
        }

        // Cap response size at 5MB to prevent OOM.
        $max_bytes = 5 * 1024 * 1024;
        $response = '';
        while (!feof($socket)) {
            if (!$this->setRemainingTimeout($socket, $deadline)) {
                fclose($socket);
                $this->lastError = 'Socket request deadline exceeded';
                return false;
            }
            $chunk = fread($socket, 8192);
            if ($chunk === false) {
                fclose($socket);
                $this->lastError = 'Socket read failed';
                return false;
            }
            $response .= $chunk;

            if (strlen($response) > $max_bytes) {
                fclose($socket);
                $this->lastError = 'Response exceeded 5MB limit';
                return false;
            }

            $info = stream_get_meta_data($socket);
            if ($info['timed_out']) {
                fclose($socket);
                $this->lastError = 'Socket read timed out';
                return false;
            }
        }
        fclose($socket);

        // Parse and validate the HTTP status line.
        $parts = explode("\r\n\r\n", $response, 2);
        if (count($parts) !== 2) {
            $this->lastError = 'Incomplete HTTP response';
            return false;
        }
        $status_line = $parts[0] ?? '';
        $body_out = $parts[1] ?? '';

        // Extract status code from the first line (e.g., "HTTP/1.0 200 OK").
        if (preg_match('/^HTTP\/\d\.\d\s+(\d{3})/', $status_line, $m)) {
            $status_code = (int) $m[1];
            $this->lastStatusCode = $status_code;
            foreach (explode("\r\n", $status_line) as $line) {
                if (stripos($line, 'Retry-After:') === 0) $this->retryAfter = trim(substr($line, 12));
            }
            if ($status_code < 200 || $status_code >= 300) {
                $this->lastError = $status_code === 401
                    ? 'Warden rejected the caller credential or Unix account. Ask the server administrator to register this installation.'
                    : "HTTP $status_code response from socket";
                return false;
            }
        } else {
            $this->lastError = 'Malformed HTTP response: no status line';
            return false;
        }

        if (preg_match('/\r\nContent-Length:\s*([0-9]+)\s*(?:\r\n|$)/i', $status_line, $length) && (int) $length[1] !== strlen($body_out)) {
            $this->lastError = 'Incomplete HTTP response body';
            return false;
        }
        return $body_out;
    }

    /** @param resource $socket */
    private function setRemainingTimeout($socket, float $deadline): bool
    {
        $remaining = $deadline - microtime(true);
        if ($remaining <= 0) return false;
        $seconds = (int) $remaining;
        return stream_set_timeout($socket, $seconds, (int) (($remaining - $seconds) * 1000000));
    }

    /**
     * Translate the collector-facing SDK contract to Warden's intentionally
     * smaller local API. Collector-only operations fail immediately instead
     * of opening a socket and waiting for a 404 response.
     */
    private function wardenPath(string $method, string $path): ?string
    {
        $method = strtoupper($method);

        if ($method === 'POST' && $path === '/api/v1/events') {
            return '/v1/events';
        }
        if ($method === 'GET' && preg_match('#^/api/v1/blocklist(?:/[a-z]+)?$#', $path)) {
            return '/v1/blocklist';
        }
        if ($method === 'GET' && preg_match('#^/api/v1/network-stats(?:\?.*)?$#', $path)) {
            return '/v1/network-stats';
        }
        if ($method === 'GET' && $path === '/api/v1/spam-blocklist') {
            return '/v1/spam-blocklist';
        }
        // Warden forwards these only when its operator turned package
        // listing on ([inventory] enabled); otherwise it answers 403.
        if ($method === 'POST' && $path === '/api/v1/inventory') {
            return '/v1/inventory';
        }
        if ($method === 'POST' && $path === '/api/v1/customer-plugins') {
            return '/v1/customer-plugins';
        }
        // Only the non-administrative plugin contract is reachable through
        // this transport. Do not turn arbitrary native paths into a confused
        // deputy for Warden's administration socket.
        $native = [
            'GET /v1/blocklist', 'GET /v1/spam-blocklist', 'GET /v1/network-stats', 'GET /v1/capabilities', 'GET /health',
            'POST /v1/events', 'POST /v1/check', 'GET /v1/receipts', 'POST /v1/receipts',
        ];
        if (in_array($method . ' ' . $path, $native, true)) {
            return $path;
        }

        $this->lastError = 'Operation is not supported by the Warden socket API: ' . $path;
        return null;
    }
}
