<?php

declare(strict_types=1);

namespace Witen\Transport;

/** Optional diagnostics; existing third-party transports remain compatible. */
interface ResponseMetadata
{
    public function getLastStatusCode(): ?int;

    public function getRetryAfter(): ?string;
}
