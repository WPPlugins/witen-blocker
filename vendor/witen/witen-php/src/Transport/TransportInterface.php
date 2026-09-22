<?php

declare(strict_types=1);

namespace Witen\Transport;

interface TransportInterface
{
    public function request(string $method, string $path, ?string $body = null, array $headers = []): string|false;

    public function getLastError(): ?string;
}
