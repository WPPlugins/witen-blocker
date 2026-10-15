<?php

declare(strict_types=1);

namespace Witen\Security;

/**
 * Structured trusted-proxy misconfiguration findings for platform admin screens.
 *
 * Each finding is {code, severity, message, facts}. Codes and fact keys are stable;
 * platforms may translate by code instead of showing the English message.
 * Severities are error, warning, and notice. No finding contains a visitor address.
 */
final class ProxyDiagnostics
{
    public const SEVERITY_ERROR = 'error', SEVERITY_WARNING = 'warning', SEVERITY_NOTICE = 'notice';
    /** Signals seen fewer times than this in 24 hours are not reported, to ignore stray probes. */
    public const THRESHOLD = 3;

    /**
     * Findings for the configuration and, when given, recent traffic.
     *
     * @return list<array{code: string, severity: string, message: string, facts: array<string, mixed>}>
     */
    public static function evaluate(TrustedProxyPolicy $policy, ?ProxyObservations $observations = null, ?int $now = null): array
    {
        $findings = self::configuration($policy);
        if ($observations !== null) {
            $totals = $observations->totals($now);
            $findings = array_merge($findings, self::traffic($policy, $totals, self::THRESHOLD));
        }
        return $findings;
    }

    /**
     * Findings for a single request, such as the admin's own settings-page request.
     *
     * @return list<array{code: string, severity: string, message: string, facts: array<string, mixed>}>
     */
    public static function forRequest(TrustedProxyPolicy $policy, ClientIpResult $result): array
    {
        $signals = array_fill_keys($result->signals, 1);
        $in = static fn (string $signal): bool => isset($signals[$signal]);
        return self::traffic($policy, [
            'signals' => $signals,
            'providers' => $in(ClientIpResult::SIGNAL_CDN_PEER_UNTRUSTED) && $result->knownProvider !== null ? [$result->knownProvider] : [],
            'scopes' => $in(ClientIpResult::SIGNAL_FORWARDED_FROM_UNTRUSTED) && $result->peerScope !== null ? [$result->peerScope] : [],
        ], 1);
    }

    /** @return list<array{code: string, severity: string, message: string, facts: array<string, mixed>}> */
    private static function configuration(TrustedProxyPolicy $policy): array
    {
        $findings = [];
        $byReason = [];
        foreach ($policy->rejectedNetworks() as $entry) {
            $byReason[$entry['reason']][] = $entry['value'];
        }
        if (isset($byReason['invalid'])) {
            $findings[] = self::finding('custom_range_invalid', self::SEVERITY_ERROR,
                'Some trusted proxy entries are not valid IP addresses or CIDR ranges and are ignored.',
                ['values' => $byReason['invalid']]);
        }
        if (isset($byReason['too_broad'])) {
            $findings[] = self::finding('custom_range_rejected', self::SEVERITY_ERROR,
                'Some trusted proxy ranges cover so much of the internet that anyone could choose their own address. They are ignored.',
                ['values' => $byReason['too_broad']]);
        }
        if (isset($byReason['limit'])) {
            $findings[] = self::finding('custom_range_limit', self::SEVERITY_ERROR,
                'Only the first ' . TrustedProxyPolicy::MAX_CUSTOM_NETWORKS . ' trusted proxy entries are used.',
                ['ignored' => count($byReason['limit'])]);
        }
        if ($policy->broadNetworks() !== []) {
            $findings[] = self::finding('custom_range_too_broad', self::SEVERITY_WARNING,
                'Some trusted proxy ranges are very broad. Anyone sending from those addresses can choose the address Witen records. List only your own proxies and load balancers.',
                ['values' => $policy->broadNetworks()]);
        }
        if ($policy->mode() === TrustedProxyPolicy::MODE_CUSTOM && $policy->customNetworks() === []) {
            $findings[] = self::finding('custom_mode_without_ranges', self::SEVERITY_WARNING,
                'Trusted proxy mode is custom, but no valid ranges are configured, so forwarded headers are ignored.', []);
        }
        if ($policy->unknownProviders() !== []) {
            $findings[] = self::finding('unknown_provider', self::SEVERITY_NOTICE,
                'Some selected CDN providers are not in the range catalog and are ignored.',
                ['providers' => $policy->unknownProviders()]);
        }
        if ($policy->mode() === TrustedProxyPolicy::MODE_AUTO && $policy->ranges()->isStale()) {
            $findings[] = self::finding('proxy_ranges_stale', self::SEVERITY_NOTICE,
                'The CDN range list has expired and could not be refreshed. The last verified copy is still in use.',
                ['issued_at' => $policy->ranges()->issuedAt, 'expires_at' => $policy->ranges()->expiresAt]);
        }
        return $findings;
    }

    /**
     * @param array{signals: array<string, int>, providers: list<string>, scopes: list<string>} $totals
     * @return list<array{code: string, severity: string, message: string, facts: array<string, mixed>}>
     */
    private static function traffic(TrustedProxyPolicy $policy, array $totals, int $threshold): array
    {
        $findings = [];
        $count = static fn (string $signal): int => $totals['signals'][$signal] ?? 0;
        if ($count(ClientIpResult::SIGNAL_CDN_PEER_UNTRUSTED) >= $threshold) {
            $names = [];
            foreach ($totals['providers'] as $provider) {
                $names[] = $policy->ranges()->providers[$provider]['name'] ?? $provider;
            }
            $findings[] = self::finding('cdn_traffic_untrusted', self::SEVERITY_WARNING,
                'Requests arrive from ' . (implode(', ', $names) ?: 'CDN') . ' addresses, but trusted-proxy handling is off for '
                . 'them. Every visitor looks like the CDN, and blocking one could block everyone behind it. Turn on automatic CDN detection.',
                ['count' => $count(ClientIpResult::SIGNAL_CDN_PEER_UNTRUSTED), 'providers' => $totals['providers'], 'mode' => $policy->mode()]);
        }
        if ($count(ClientIpResult::SIGNAL_FORWARDED_FROM_UNTRUSTED) >= $threshold) {
            $local = array_values(array_intersect($totals['scopes'], ['loopback', 'private']));
            $findings[] = self::finding('forwarded_headers_untrusted_peer', $local === [] ? self::SEVERITY_NOTICE : self::SEVERITY_WARNING,
                $local === []
                    ? 'Some requests carry forwarded-address headers but do not come from a known proxy. They are ignored. This is normal for probes; if your site is behind a proxy, add its addresses.'
                    : 'Requests carry forwarded-address headers from a local or private address that is not a trusted proxy. If you run a reverse proxy or load balancer, add its address to the trusted proxy list.',
                ['count' => $count(ClientIpResult::SIGNAL_FORWARDED_FROM_UNTRUSTED), 'peer_scopes' => $totals['scopes']]);
        }
        if ($count(ClientIpResult::SIGNAL_TRUSTED_WITHOUT_CLIENT) >= $threshold) {
            $findings[] = self::finding('trusted_proxy_without_client', self::SEVERITY_WARNING,
                'Requests from a trusted proxy did not include a usable visitor address, so the proxy address was recorded and is never blocked. Check that the proxy sends X-Forwarded-For.',
                ['count' => $count(ClientIpResult::SIGNAL_TRUSTED_WITHOUT_CLIENT)]);
        }
        return $findings;
    }

    private static function finding(string $code, string $severity, string $message, array $facts): array
    {
        return ['code' => $code, 'severity' => $severity, 'message' => $message, 'facts' => $facts];
    }
}
