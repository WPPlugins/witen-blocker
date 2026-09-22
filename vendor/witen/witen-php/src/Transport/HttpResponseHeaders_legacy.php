<?php
declare(strict_types=1);

namespace Witen\Transport;

/**
 * Legacy fallback for PHP < 8.4 — receives $http_response_header from
 * the caller scope. Kept in a separate file to avoid compile-time
 * deprecation of the magic variable on PHP 8.4+.
 *
 * @param array<string> $responseHeaders The response headers from the caller's
 *   $http_response_header magic variable.
 * @return array<string>|null
 * @deprecated Internal use only, not part of the public API.
 */
function httpResponseHeadersLegacy(array $responseHeaders): ?array
{
    return $responseHeaders;
}
