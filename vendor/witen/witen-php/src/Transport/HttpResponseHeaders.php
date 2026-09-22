<?php
declare(strict_types=1);

namespace Witen\Transport;

/**
 * Returns HTTP response headers from the last file_get_contents or
 * similar wrapper call. Uses http_get_last_response_headers() on PHP
 * 8.4+ and falls back to passing the locally-captured
 * $http_response_header on older versions.
 *
 * @param array<string>|null $responseHeaders On PHP < 8.4, the caller
 *   must pass the $http_response_header captured in its own scope.
 * @return array<string>|null
 */
function httpResponseHeaders(?array $responseHeaders = null): ?array
{
    if (function_exists('http_get_last_response_headers')) {
        return http_get_last_response_headers();
    }

    // On PHP < 8.4, load the legacy function from a separate file
    // so that $http_response_header never appears in this file.
    if (PHP_VERSION_ID < 80400) {
        static $loaded = false;
        if (!$loaded) {
            require_once __DIR__ . '/HttpResponseHeaders_legacy.php';
            $loaded = true;
        }
        return httpResponseHeadersLegacy($responseHeaders ?? []);
    }

    return null;
}
