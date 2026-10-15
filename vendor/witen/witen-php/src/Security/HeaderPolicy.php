<?php

declare(strict_types=1);

namespace Witen\Security;

/**
 * Request headers Witen may keep in events and stored raw log lines.
 *
 * Mirrors the collector's internal/headerpolicy package: data/header-allowlist.json is a
 * verbatim copy of its allowlist.json, and compile(), allowed(), truncation, header-map
 * filtering, and raw-line sanitization follow the same rules. Only allowlisted header
 * names survive, with bounded values; cookies, credentials, signatures, and any name
 * containing a denied fragment are dropped. Change the collector, Warden, and this copy
 * together.
 */
final class HeaderPolicy
{
    private const TABLE_FIELDS = [
        'comment', 'version', 'max_value_bytes', 'max_values_per_header', 'allow', 'deny_names', 'deny_substrings', 'deny_exceptions',
    ];
    /** Fields every Traefik JSON access log carries; header fields are recognized only in such objects. */
    private const TRAEFIK_MARKERS = ['ClientAddr', 'RequestMethod', 'DownstreamStatus', 'RequestHost', 'StartUTC'];
    private const TRAEFIK_PREFIXES = ['request_', 'downstream_', 'origin_'];
    private const JSON_FLAGS = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE;

    private static ?self $default = null;

    /**
     * @param array<string, true> $allowExact
     * @param list<string> $allowPrefixes
     * @param array<string, true> $denyNames
     * @param list<string> $denySubstrings
     * @param array<string, true> $exceptions
     */
    private function __construct(
        public readonly int $maxValueBytes,
        public readonly int $maxValues,
        private readonly array $allowExact,
        private readonly array $allowPrefixes,
        private readonly array $denyNames,
        private readonly array $denySubstrings,
        private readonly array $exceptions,
    ) {
    }

    /** The bundled table. A damaged copy fails loudly instead of letting headers through. */
    public static function default(): self
    {
        if (self::$default === null) {
            try {
                self::$default = self::compile((string) @file_get_contents(self::tablePath()));
            } catch (\InvalidArgumentException $error) {
                throw new \LogicException('The bundled header allowlist is damaged; reinstall the SDK.', 0, $error);
            }
        }
        return self::$default;
    }

    public static function tablePath(): string
    {
        return __DIR__ . '/data/header-allowlist.json';
    }

    /**
     * Validate a table and build a policy. Every name must be a valid HTTP field name (a trailing *
     * is allowed in allow only), names must be unique case-insensitively, limits must be positive,
     * and an allowed name may not also be denied unless deny_exceptions lists it.
     */
    public static function compile(string $json): self
    {
        try {
            $object = json_decode($json, false, 8, JSON_THROW_ON_ERROR);
        } catch (\JsonException $error) {
            throw new \InvalidArgumentException('header table: ' . $error->getMessage(), 0, $error);
        }
        if (!$object instanceof \stdClass) {
            throw new \InvalidArgumentException('header table: not an object');
        }
        $table = get_object_vars($object);
        foreach (array_keys($table) as $field) {
            if (!in_array($field, self::TABLE_FIELDS, true)) {
                throw new \InvalidArgumentException('header table: unknown field "' . $field . '"');
            }
        }
        $lists = [];
        foreach (['allow', 'deny_names', 'deny_substrings', 'deny_exceptions'] as $field) {
            $value = $table[$field] ?? [];
            if (!is_array($value) || !array_is_list($value) || array_filter($value, 'is_string') !== $value) {
                throw new \InvalidArgumentException('header table: ' . $field . ' must be a list of strings');
            }
            $lists[$field] = $value;
        }
        if (($table['version'] ?? 0) !== 1) {
            throw new \InvalidArgumentException('unsupported version ' . json_encode($table['version'] ?? 0));
        }
        $maxBytes = $table['max_value_bytes'] ?? 0;
        $maxValues = $table['max_values_per_header'] ?? 0;
        if (!is_int($maxBytes) || !is_int($maxValues) || $maxBytes <= 0 || $maxValues <= 0) {
            throw new \InvalidArgumentException('value limits must be positive');
        }
        if ($lists['allow'] === [] || $lists['deny_names'] === [] || $lists['deny_substrings'] === []) {
            throw new \InvalidArgumentException('allow, deny_names and deny_substrings must not be empty');
        }
        $seen = [];
        $unique = static function (string $list, string $name) use (&$seen): void {
            $key = strtolower($name);
            if (isset($seen[$key])) {
                throw new \InvalidArgumentException(sprintf('%s: "%s" duplicates an entry in %s', $list, $name, $seen[$key]));
            }
            $seen[$key] = $list;
        };
        $denyNames = [];
        foreach ($lists['deny_names'] as $name) {
            if (!self::isFieldName($name)) {
                throw new \InvalidArgumentException('deny_names: invalid name "' . $name . '"');
            }
            $unique('deny_names', $name);
            $denyNames[strtolower($name)] = true;
        }
        $substrings = [];
        foreach ($lists['deny_substrings'] as $fragment) {
            if (!self::isFieldName($fragment) || strtolower($fragment) !== $fragment) {
                throw new \InvalidArgumentException('deny_substrings: "' . $fragment . '" must be a lowercase field-name fragment');
            }
            if (in_array($fragment, $substrings, true)) {
                throw new \InvalidArgumentException('deny_substrings: duplicate "' . $fragment . '"');
            }
            $substrings[] = $fragment;
        }
        $declared = [];
        foreach ($lists['deny_exceptions'] as $name) {
            if (!self::isFieldName($name)) {
                throw new \InvalidArgumentException('deny_exceptions: invalid name "' . $name . '"');
            }
            $declared[strtolower($name)] = true;
        }
        $exact = [];
        $prefixes = [];
        $exceptions = [];
        foreach ($lists['allow'] as $name) {
            $pattern = str_ends_with($name, '*') ? substr($name, 0, -1) : $name;
            if (!self::isFieldName($pattern) || str_contains($pattern, '*')) {
                throw new \InvalidArgumentException('allow: invalid name "' . $name . '"');
            }
            $unique('allow', $name);
            $lower = strtolower($pattern);
            if (isset($declared[$lower])) {
                if ($pattern !== $name) {
                    throw new \InvalidArgumentException('allow: exception "' . $name . '" cannot be a wildcard');
                }
                $exceptions[$lower] = true;
                $exact[$lower] = true;
                continue;
            }
            if (self::deniedBy($lower, $denyNames, $substrings)) {
                throw new \InvalidArgumentException('allow: "' . $name . '" is also denied; list it in deny_exceptions or remove it');
            }
            if ($pattern !== $name) {
                $prefixes[] = $lower;
            } else {
                $exact[$lower] = true;
            }
        }
        if (count($exceptions) !== count($declared)) {
            throw new \InvalidArgumentException('deny_exceptions: every exception must also be an exact allow entry');
        }
        return new self($maxBytes, $maxValues, $exact, $prefixes, $denyNames, $substrings, $exceptions);
    }

    /** A non-empty RFC 9110 token. */
    public static function isFieldName(mixed $name): bool
    {
        return is_string($name) && preg_match("/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/D", $name) === 1;
    }

    /** Whether a header with this name may be kept. ASCII case-insensitive; invalid names never are. */
    public function allowed(string $name): bool
    {
        if (!self::isFieldName($name)) {
            return false;
        }
        $lower = strtolower($name);
        if (isset($this->exceptions[$lower])) {
            return true;
        }
        if (self::deniedBy($lower, $this->denyNames, $this->denySubstrings)) {
            return false;
        }
        if (isset($this->allowExact[$lower])) {
            return true;
        }
        foreach ($this->allowPrefixes as $prefix) {
            if (str_starts_with($lower, $prefix)) {
                return true;
            }
        }
        return false;
    }

    /** Cut a value to the byte limit without splitting a UTF-8 sequence. */
    public function truncate(string $value): string
    {
        if (strlen($value) <= $this->maxValueBytes) {
            return $value;
        }
        $cut = $this->maxValueBytes;
        while ($cut > 0 && (ord($value[$cut]) & 0xC0) === 0x80) {
            $cut--;
        }
        return substr($value, 0, $cut);
    }

    /**
     * Keep allowed headers with bounded values. A value is a string, or a list of strings of which
     * at most max_values_per_header are kept (non-strings dropped); any other value drops the header.
     *
     * @param array<array-key, mixed> $headers name => value
     * @return array<string, string|list<string>>
     */
    public function sanitizeHeaders(array $headers): array
    {
        $kept = [];
        foreach ($headers as $name => $value) {
            $name = (string) $name;
            if (!$this->allowed($name)) {
                continue;
            }
            $value = $this->sanitizeValue($value);
            if ($value !== null) {
                $kept[$name] = $value;
            }
        }
        return $kept;
    }

    /** @return string|list<string>|null */
    private function sanitizeValue(mixed $value): string|array|null
    {
        if (is_string($value)) {
            return $this->truncate($value);
        }
        if (!is_array($value) || !array_is_list($value)) {
            return null;
        }
        $values = [];
        foreach ($value as $item) {
            if (count($values) === $this->maxValues) {
                break;
            }
            if (is_string($item)) {
                $values[] = $this->truncate($item);
            }
        }
        return $values;
    }

    /**
     * Remove disallowed headers from a JSON access-log line and bound the values of the rest.
     *
     * Recognizes Caddy's request.headers and resp_headers maps and Traefik's request_,
     * downstream_, and origin_ header fields. Lines that are not a JSON object, or carry none
     * of these shapes and no duplicate member names, are returned unchanged. Re-encoded
     * objects use sorted keys and compact JSON, so the result is a fixed point.
     *
     * @return array{0: string, 1: bool} sanitized line, whether it differs from $raw
     */
    public function sanitizeRawLine(string $raw): array
    {
        $trimmed = trim($raw, " \t\n\r");
        if (!str_starts_with($trimmed, '{')) {
            return [$raw, false];
        }
        try {
            $top = json_decode($trimmed, false, 512, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
        } catch (\JsonException) {
            return [$raw, false];
        }
        if (!$top instanceof \stdClass) {
            return [$raw, false];
        }
        $touched = self::hasDuplicateKeys($trimmed);
        $members = get_object_vars($top);
        if (isset($members['request']) && $members['request'] instanceof \stdClass) {
            $request = get_object_vars($members['request']);
            if (array_key_exists('headers', $request)) {
                $headers = $this->sanitizeHeaderObject($request['headers']);
                if ($headers === null) {
                    unset($request['headers']);
                } else {
                    $request['headers'] = $headers;
                }
                $members['request'] = self::sorted($request);
                $touched = true;
            }
        }
        if (array_key_exists('resp_headers', $members)) {
            $headers = $this->sanitizeHeaderObject($members['resp_headers']);
            if ($headers === null) {
                unset($members['resp_headers']);
            } else {
                $members['resp_headers'] = $headers;
            }
            $touched = true;
        }
        if (array_intersect(self::TRAEFIK_MARKERS, array_map('strval', array_keys($members))) !== []) {
            foreach ($members as $key => $value) {
                $name = self::traefikHeaderName((string) $key);
                if ($name === null) {
                    continue;
                }
                $touched = true;
                $value = $this->allowed($name) ? $this->sanitizeValue($value) : null;
                if ($value === null) {
                    unset($members[$key]);
                } else {
                    $members[$key] = $value;
                }
            }
        }
        if (!$touched) {
            return [$raw, false];
        }
        $out = json_encode(self::sorted($members), self::JSON_FLAGS);
        if ($out === false) {
            return [$raw, false];
        }
        return [$out, $out !== $raw];
    }

    /** A header container that is not a JSON object is dropped whole: its contents cannot be checked. */
    private function sanitizeHeaderObject(mixed $headers): ?\stdClass
    {
        if (!$headers instanceof \stdClass) {
            return null;
        }
        $kept = [];
        foreach (get_object_vars($headers) as $name => $value) {
            $name = (string) $name;
            if (!$this->allowed($name)) {
                continue;
            }
            $value = $this->sanitizeValue($value);
            if ($value !== null) {
                $kept[$name] = $value;
            }
        }
        return self::sorted($kept);
    }

    /** @param array<array-key, mixed> $members */
    private static function sorted(array $members): \stdClass
    {
        ksort($members, SORT_STRING);
        return (object) $members;
    }

    private static function traefikHeaderName(string $key): ?string
    {
        foreach (self::TRAEFIK_PREFIXES as $prefix) {
            if (str_starts_with($key, $prefix) && strlen($key) > strlen($prefix)) {
                return substr($key, strlen($prefix));
            }
        }
        return null;
    }

    /** @param array<string, true> $names @param list<string> $fragments */
    private static function deniedBy(string $lower, array $names, array $fragments): bool
    {
        if (isset($names[$lower])) {
            return true;
        }
        foreach ($fragments as $fragment) {
            if (str_contains($lower, $fragment)) {
                return true;
            }
        }
        return false;
    }

    /** Whether any object in already-parsed JSON repeats a member name (after unescaping). */
    public static function hasDuplicateKeys(string $json): bool
    {
        if (!preg_match_all('/"(?:[^"\\\\]|\\\\.)*"|[{}\[\]:,]|[^\s{}\[\]:,"]+/s', $json, $matches)) {
            return false;
        }
        /** @var list<array{object: bool, expectKey: bool, keys: array<string, true>}> $stack */
        $stack = [];
        foreach ($matches[0] as $token) {
            $depth = count($stack) - 1;
            if ($depth >= 0 && $stack[$depth]['object'] && $stack[$depth]['expectKey'] && $token[0] === '"') {
                $key = json_decode($token, false, 1, JSON_INVALID_UTF8_SUBSTITUTE);
                $key = is_string($key) ? $key : $token;
                if (isset($stack[$depth]['keys'][$key])) {
                    return true;
                }
                $stack[$depth]['keys'][$key] = true;
                $stack[$depth]['expectKey'] = false;
                continue;
            }
            if ($token === ':') {
                continue;
            }
            if ($token === ',') {
                if ($depth >= 0 && $stack[$depth]['object']) {
                    $stack[$depth]['expectKey'] = true;
                }
                continue;
            }
            if ($token === '{' || $token === '[') {
                $stack[] = ['object' => $token === '{', 'expectKey' => $token === '{', 'keys' => []];
                continue;
            }
            if ($token === '}' || $token === ']') {
                array_pop($stack);
                if ($stack === []) {
                    return false;
                }
            }
        }
        return false;
    }
}
