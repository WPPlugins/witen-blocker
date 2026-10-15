<?php

declare(strict_types=1);

namespace Witen\Security;

/**
 * Supplies signed witen.proxy-ranges/v1 or /v2 documents to ProxyRangeCatalog::refresh().
 *
 * A later SDK release implements this against the collector's
 * GET /api/v1/proxy-ranges. Platforms may implement it with their own HTTP
 * client. Request handling must never call a source.
 */
interface ProxyRangeSource
{
    /**
     * Return the raw signed document, or null when the installed version is current.
     * Throw on transport or HTTP failure; the catalog keeps its last good copy.
     */
    public function fetch(?string $installedVersion): ?string;
}
