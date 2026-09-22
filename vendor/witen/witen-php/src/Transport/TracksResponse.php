<?php

declare(strict_types=1);

namespace Witen\Transport;

trait TracksResponse
{
    private ?int $lastStatusCode = null;
    private ?string $retryAfter = null;

    public function getLastStatusCode(): ?int
    {
        return $this->lastStatusCode;
    }

    public function getRetryAfter(): ?string
    {
        return $this->retryAfter;
    }

    private function resetResponseMetadata(): void
    {
        $this->lastStatusCode = null;
        $this->retryAfter = null;
    }
}
