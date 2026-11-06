<?php

declare(strict_types=1);

namespace Witen;

/**
 * Event categories the SDK produces or defines for plugins to send.
 *
 * The Collector owns the list of categories it accepts and scores
 * (contracts/event-categories.json in this repository). Every category here
 * must be in that contract; the tests enforce it. Plugins that forward SDK
 * findings can test their own categories against all().
 *
 * Client::bufferEvent(), Client::submitEvents() and BackgroundDelivery::enqueue()
 * still accept any category. The Collector stores a category it does not
 * list, but never scores or publishes it.
 */
final class EventCategories
{
    // RequestClassifier::classify() findings. Joomla and Matomo send them unprefixed.
    public const SENSITIVE_FILE_PROBE = 'sensitive_file_probe';
    public const PATH_TRAVERSAL = 'path_traversal';
    public const MALICIOUS_INPUT = 'malicious_input';
    public const WEBSHELL_PROBE = 'webshell_probe';
    public const CONTEXT_MISMATCH = 'context_mismatch';
    public const BOT_ATTACK_TOOL = 'bot_attack_tool';
    public const BOT_AI_CRAWLER = 'bot_ai_crawler';
    public const BOT_SEARCH_CRAWLER = 'bot_search_crawler';
    public const BOT_AUTOMATION = 'bot_automation';

    // Protection observations built from SDK helpers (ClientIpResolver,
    // BotIdentityVerifier, Collector feeds). Plugins send them unprefixed.
    public const HEADER_SPOOF = 'header_spoof';
    public const TOR_EXIT = 'tor_exit';
    public const MISSING_USER_AGENT = 'missing_user_agent';
    public const NAMED_BOT_VERIFIED = 'named_bot_verified';
    public const NAMED_BOT_SPOOFED = 'named_bot_spoofed';
    public const NAMED_BOT_OBSERVED = 'named_bot_observed';

    /** @return list<string> Every category RequestClassifier::classify() can return. */
    public static function classifier(): array
    {
        return [
            self::SENSITIVE_FILE_PROBE,
            self::PATH_TRAVERSAL,
            self::MALICIOUS_INPUT,
            self::WEBSHELL_PROBE,
            self::CONTEXT_MISMATCH,
            self::BOT_ATTACK_TOOL,
            self::BOT_AI_CRAWLER,
            self::BOT_SEARCH_CRAWLER,
            self::BOT_AUTOMATION,
        ];
    }

    /** @return list<string> Protection observations plugins build from SDK helpers. */
    public static function protection(): array
    {
        return [
            self::HEADER_SPOOF,
            self::TOR_EXIT,
            self::MISSING_USER_AGENT,
            self::NAMED_BOT_VERIFIED,
            self::NAMED_BOT_SPOOFED,
            self::NAMED_BOT_OBSERVED,
        ];
    }

    /** @return list<string> Every category in this registry, without duplicates. */
    public static function all(): array
    {
        return [...self::classifier(), ...self::protection()];
    }
}
