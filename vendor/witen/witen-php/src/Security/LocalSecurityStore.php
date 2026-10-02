<?php
declare(strict_types=1);

namespace Witen\Security;

/**
 * Atomic, filesystem-backed local policy and audit state for CMS adapters.
 *
 * The store deliberately knows nothing about a CMS. Adapters choose event
 * category names and provide platform settings as defaults.
 */
class LocalSecurityStore
{
    private const MAX_EVENTS = 500;

    public function __construct(private readonly string $path, private readonly array $defaults = [])
    {
    }

    public function block(string $network, string $label = 'Manual block'): void
    {
        $network = NetworkAddress::normalize($network);
        $this->mutate(function (array &$state) use ($network, $label): void {
            unset($state['allowlist'][$network]);
            $state['blocklist'][$network] = ['label' => $this->label($label), 'created_at' => time()];
            $this->append($state, 'policy_block_added', $network, ['label' => $label]);
        });
    }

    public function allow(string $network, string $label = 'Manual allow'): void
    {
        $network = NetworkAddress::normalize($network);
        $this->mutate(function (array &$state) use ($network, $label): void {
            unset($state['blocklist'][$network]);
            $state['allowlist'][$network] = ['label' => $this->label($label), 'created_at' => time()];
            $this->append($state, 'policy_allow_added', $network, ['label' => $label]);
        });
    }

    public function remove(string $network): void
    {
        $network = NetworkAddress::normalize($network);
        $this->mutate(function (array &$state) use ($network): void {
            $changed = isset($state['blocklist'][$network]) || isset($state['allowlist'][$network]);
            unset($state['blocklist'][$network], $state['allowlist'][$network]);
            if ($changed) $this->append($state, 'policy_removed', $network);
        });
    }

    public function applyBulk(string $action, array $networks): int
    {
        if (!in_array($action, ['remove', 'allow'], true) || $networks === [] || count($networks) > 100) {
            throw new \InvalidArgumentException('Choose a valid action and between 1 and 100 entries.');
        }
        $normalized = [];
        foreach ($networks as $network) {
            if (!is_string($network)) throw new \InvalidArgumentException('Policy entries must be strings.');
            $normalized[] = NetworkAddress::normalize($network);
        }
        $normalized = array_values(array_unique($normalized));
        $changed = 0;
        $this->mutate(function (array &$state) use ($action, $normalized, &$changed): void {
            foreach ($normalized as $network) {
                if ($action === 'remove' && (isset($state['blocklist'][$network]) || isset($state['allowlist'][$network]))) {
                    unset($state['blocklist'][$network], $state['allowlist'][$network]);
                    $changed++;
                } elseif ($action === 'allow' && isset($state['blocklist'][$network])) {
                    $entry = $state['blocklist'][$network];
                    unset($state['blocklist'][$network]);
                    $state['allowlist'][$network] = $entry;
                    $changed++;
                }
            }
            if ($changed > 0) $this->append($state, 'policy_bulk_' . $action, '127.0.0.1', ['label' => (string) $changed]);
        });
        return $changed;
    }

    public function isAllowed(string $ip): bool
    {
        return $this->matches($this->read()['allowlist'], $ip);
    }

    public function isBlocked(string $ip): bool
    {
        return !NetworkAddress::isLocalMachine($ip) && !$this->isAllowed($ip) && $this->matches($this->read()['blocklist'], $ip);
    }

    public function record(string $category, string $ip, array $context = []): void
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false || NetworkAddress::isLocalMachine($ip)) return;
        $this->mutate(function (array &$state) use ($category, $ip, $context): void {
            $settings = $this->settings();
            $this->append($state, $category, $ip, $context);
            if (!$this->isLoginFailure($category) && $category !== 'login_success' && !str_ends_with($category, '_login_success')) return;
            $key = $this->loginKey($ip, (string) ($settings['privacy_mode'] ?? 'standard'));
            $now = time();
            $cutoff = $now - (int) $settings['login_window_seconds'];
            foreach ($state['login_failures'] as $identity => $timestamps) {
                $timestamps = is_array($timestamps) ? array_values(array_filter($timestamps, static fn (mixed $timestamp): bool => is_int($timestamp) && $timestamp >= $cutoff && $timestamp <= $now)) : [];
                if ($timestamps === []) unset($state['login_failures'][$identity]);
                else $state['login_failures'][$identity] = array_slice($timestamps, -50);
            }
            if ($this->isLoginFailure($category)) {
                if (isset($state['login_failures'][$key]) || count($state['login_failures']) < 4096) {
                    $state['login_failures'][$key][] = $now;
                    $state['login_failures'][$key] = array_slice($state['login_failures'][$key], -50);
                }
            } else {
                unset($state['login_failures'][$key]);
            }
            $failures = count($state['login_failures'][$key] ?? []);
            \Witen\Security\LoginThrottle::record(
                $state['login_bans'],
                $key,
                $category,
                $failures,
                (int) $settings['login_failure_limit'],
                (int) $settings['login_window_seconds'],
                (bool) $settings['login_defense_enabled'],
                $now,
            );
        });
    }

    public function settings(): array
    {
        $defaults = [
            'context_policy' => 'block',
            'missing_agent_policy' => 'monitor',
            'invalid_client_policy' => 'monitor',
            'tor_policy' => 'monitor',
            'login_defense_enabled' => true,
            'login_failure_limit' => 5,
            'login_window_seconds' => 900,
            'privacy_mode' => 'standard',
            'event_retention_days' => 30,
            'bot_policies' => [
                'bot_attack_tool' => 'block',
                'bot_ai_crawler' => 'monitor',
                'bot_search_crawler' => 'monitor',
                'bot_automation' => 'monitor',
            ],
        ];
        $settings = array_replace($defaults, $this->defaults, $this->read()['settings']);
        if (!is_array($settings['bot_policies'] ?? null)) $settings['bot_policies'] = $defaults['bot_policies'];
        return $settings;
    }

    public function updateSettings(array $input): void
    {
        $context = (string) ($input['context_policy'] ?? 'block');
        $missing = (string) ($input['missing_agent_policy'] ?? 'monitor');
        $invalid = (string) ($input['invalid_client_policy'] ?? 'monitor');
        $tor = (string) ($input['tor_policy'] ?? 'monitor');
        $enabled = filter_var($input['login_defense_enabled'] ?? true, FILTER_VALIDATE_BOOL);
        $limit = filter_var($input['login_failure_limit'] ?? 5, FILTER_VALIDATE_INT);
        $window = filter_var($input['login_window_seconds'] ?? 900, FILTER_VALIDATE_INT);
        $privacy = (string) ($input['privacy_mode'] ?? 'standard');
        $retention = filter_var($input['event_retention_days'] ?? 30, FILTER_VALIDATE_INT);
        if (!in_array($context, ['monitor', 'block'], true) || !in_array($missing, ['monitor', 'block'], true)
            || !in_array($invalid, ['monitor', 'block'], true) || !in_array($tor, ['allow', 'monitor', 'block'], true)
            || $limit === false || $limit < 3 || $limit > 50 || $window === false || $window < 60 || $window > 86400
            || !in_array($privacy, ['standard', 'minimized'], true) || $retention === false || $retention < 1 || $retention > 365) {
            throw new \InvalidArgumentException('Invalid request policy.');
        }
        $policies = [];
        foreach (['bot_attack_tool', 'bot_ai_crawler', 'bot_search_crawler', 'bot_automation'] as $category) {
            $policy = (string) (($input['bot_policies'] ?? [])[$category] ?? ($category === 'bot_attack_tool' ? 'block' : 'monitor'));
            if (!in_array($policy, ['monitor', 'block'], true)) throw new \InvalidArgumentException('Invalid bot policy.');
            $policies[$category] = $policy;
        }
        $this->mutate(function (array &$state) use ($context, $missing, $invalid, $tor, $enabled, $limit, $window, $privacy, $retention, $policies): void {
            $state['settings'] = [
                'context_policy' => $context, 'missing_agent_policy' => $missing, 'invalid_client_policy' => $invalid,
                'tor_policy' => $tor, 'login_defense_enabled' => $enabled, 'login_failure_limit' => $limit,
                'login_window_seconds' => $window, 'privacy_mode' => $privacy, 'event_retention_days' => $retention,
                'bot_policies' => $policies,
            ];
            $this->append($state, 'settings_updated', '127.0.0.1');
        });
    }

    public function isLoginRateLimited(string $ip, ?int $now = null): bool
    {
        if (NetworkAddress::isLocalMachine($ip)) return false;
        $settings = $this->settings();
        if (!$settings['login_defense_enabled'] || $this->isAllowed($ip) || filter_var($ip, FILTER_VALIDATE_IP) === false) return false;
        $state = $this->read();
        return \Witen\Security\LoginThrottle::isActive(
            $state['login_bans'],
            $this->loginKey($ip, (string) ($settings['privacy_mode'] ?? 'standard')),
            $now,
        );
    }

    public function snapshot(): array { return $this->read(); }

    public function pruneEvents(int $before): int
    {
        if ($before < 0) throw new \InvalidArgumentException('Invalid retention cutoff.');
        $removed = 0;
        $this->mutate(function (array &$state) use ($before, &$removed): void {
            $count = count($state['events']);
            $state['events'] = array_values(array_filter($state['events'], static fn (array $event): bool => (int) ($event['timestamp'] ?? 0) >= $before));
            $removed = $count - count($state['events']);
        });
        return $removed;
    }

    public function clearEvents(): int
    {
        $removed = 0;
        $this->mutate(function (array &$state) use (&$removed): void { $removed = count($state['events']); $state['events'] = []; });
        return $removed;
    }

    public function exportEvents(): string
    {
        return json_encode(['schema_version' => 'witen.audit/v1', 'exported_at' => time(), 'events' => $this->read()['events']], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    }

    public function stats(): array
    {
        $state = $this->read();
        return ['manual_blocks' => count($state['blocklist']), 'allowlist' => count($state['allowlist']), 'events_total' => count($state['events'])];
    }

    public function policyPage(string $query = '', int $page = 1, int $limit = 25): array
    {
        if ($page < 1 || $limit < 1 || $limit > 100) throw new \InvalidArgumentException('Invalid policy page.');
        $query = substr(trim($query), 0, 128);
        $rows = [];
        $state = $this->read();
        foreach (['allowlist' => 'allow', 'blocklist' => 'block'] as $key => $decision) {
            foreach ($state[$key] as $network => $entry) {
                $label = (string) ($entry['label'] ?? '');
                if ($query !== '' && stripos((string) $network, $query) === false && stripos($label, $query) === false && stripos($decision, $query) === false) continue;
                $rows[] = ['network' => (string) $network, 'decision' => $decision, 'label' => $label];
            }
        }
        usort($rows, static fn (array $left, array $right): int => strcmp($left['network'], $right['network']));
        $total = count($rows);
        $pages = max(1, (int) ceil($total / $limit));
        $page = min($page, $pages);
        return ['items' => array_slice($rows, ($page - 1) * $limit, $limit), 'query' => $query, 'page' => $page, 'pages' => $pages, 'total' => $total];
    }

    private function matches(array $entries, string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) return false;
        foreach (array_keys($entries) as $network) if (NetworkAddress::contains((string) $network, $ip)) return true;
        return false;
    }

    private function mutate(callable $callback): void
    {
        $directory = dirname($this->path);
        if (!is_dir($directory) && !mkdir($directory, 0700, true) && !is_dir($directory)) throw new \RuntimeException('Unable to create local state directory.');
        $lock = fopen($this->path . '.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX)) throw new \RuntimeException('Unable to lock local state.');
        try {
            $state = $this->read();
            $callback($state);
            $temporary = tempnam($directory, '.witen-state-');
            if ($temporary === false) throw new \RuntimeException('Unable to create temporary state.');
            try {
                $json = json_encode($state, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
                if (file_put_contents($temporary, $json, LOCK_EX) === false || !chmod($temporary, 0600) || !rename($temporary, $this->path)) throw new \RuntimeException('Unable to persist local state.');
            } finally { if (is_file($temporary)) unlink($temporary); }
        } finally { flock($lock, LOCK_UN); fclose($lock); }
    }

    private function read(): array
    {
        $empty = ['version' => 1, 'blocklist' => [], 'allowlist' => [], 'events' => [], 'settings' => [], 'login_bans' => [], 'login_failures' => []];
        if (!is_file($this->path)) return $empty;
        try { $decoded = json_decode((string) file_get_contents($this->path), true, 32, JSON_THROW_ON_ERROR); }
        catch (\Throwable) { return $empty; }
        if (!is_array($decoded)) return $empty;
        $state = array_replace($empty, array_intersect_key($decoded, $empty));
        // Migrate existing observation history once, before audit-log removal.
        if (!array_key_exists('login_failures', $decoded) && is_array($state['events'])) {
            foreach (array_reverse($state['events']) as $event) {
                if (!is_array($event) || !$this->isLoginFailure((string) ($event['category'] ?? ''))) continue;
                $key = (string) ($event['ip'] ?? '');
                $timestamp = $event['timestamp'] ?? null;
                if ($key === '' || !is_int($timestamp) || $timestamp < time() - 86400 || $timestamp > time()) continue;
                if (!isset($state['login_failures'][$key]) && count($state['login_failures']) >= 4096) continue;
                $state['login_failures'][$key][] = $timestamp;
                $state['login_failures'][$key] = array_slice($state['login_failures'][$key], -50);
            }
        }
        foreach (array_keys($empty) as $key) {
            if (!is_array($state[$key]) && $key !== 'version') $state[$key] = $empty[$key];
        }
        $state['blocklist'] = $this->sanitizeNetworks($state['blocklist']);
        $state['allowlist'] = $this->sanitizeNetworks($state['allowlist']);
        $state['events'] = array_values(array_filter($state['events'], static fn (mixed $event): bool => is_array($event)));
        $state['login_bans'] = array_filter($state['login_bans'], static fn (mixed $expires, mixed $identity): bool => is_string($identity) && is_int($expires), ARRAY_FILTER_USE_BOTH);
        return $state;
    }

    private function append(array &$state, string $category, string $ip, array $context = []): void
    {
        if (($this->settings()['privacy_mode'] ?? 'standard') === 'minimized' && filter_var($ip, FILTER_VALIDATE_IP) !== false) {
            $ip = 'sha256:' . hash('sha256', (string) inet_pton($ip));
            if (isset($context['username'])) $context['username'] = 'sha256:' . substr(hash('sha256', strtolower(trim((string) $context['username']))), 0, 16);
        }
        $safe = [];
        foreach (['request_uri', 'username', 'label', 'reason'] as $key) if (isset($context[$key]) && is_scalar($context[$key])) $safe[$key] = substr((string) $context[$key], 0, 500);
        array_unshift($state['events'], array_merge(['timestamp' => time(), 'category' => substr($category, 0, 80), 'ip' => $ip], $safe));
        $state['events'] = array_slice($state['events'], 0, self::MAX_EVENTS);
    }

    private function isLoginFailure(string $category): bool
    {
        return $category === 'login_failed' || str_ends_with($category, '_login_failed');
    }

    private function loginKey(string $ip, string $privacyMode): string
    {
        return $privacyMode === 'minimized' ? 'sha256:' . hash('sha256', (string) inet_pton($ip)) : $ip;
    }

    private function label(string $label): string
    {
        $label = trim(preg_replace('/[\x00-\x1F\x7F]/', '', $label) ?? '');
        return substr($label !== '' ? $label : 'Manual policy', 0, 120);
    }

    private function sanitizeNetworks(array $entries): array
    {
        $clean = [];
        foreach ($entries as $network => $entry) {
            if (!is_string($network) || !is_array($entry)) continue;
            try {
                $clean[NetworkAddress::normalize($network)] = $entry;
            } catch (\Throwable) {
                continue;
            }
        }
        return $clean;
    }
}
