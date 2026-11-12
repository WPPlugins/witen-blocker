<?php
/**
 * Every event category this plugin sends to the Collector or the local Warden.
 *
 * The Collector owns the accepted list (contracts/event-categories.json in the
 * plugin source). Tests require every category here to be in that contract.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

final class Witen_Event_Categories {
    public const HEADER_SPOOF = 'header_spoof';
    public const HTTP_404_PROBE = 'http_404_probe';
    public const HTTP_BLOCKED = 'http_blocked';
    public const HTTP_COMMENT = 'http_comment';
    public const HTTP_COMMENT_SPAM = 'http_comment_spam';
    public const HTTP_FAKE_CRAWLER = 'http_fake_crawler';
    public const HTTP_GIT_ACCESS = 'http_git_access';
    public const HTTP_REGISTRATION_SPAM = 'http_registration_spam';
    public const HTTP_USER_REGISTERED = 'http_user_registered';
    public const HTTP_WEBSHELL_PROBE = 'http_webshell_probe';
    public const HTTP_WORDPRESS_2FA_FAILED = 'http_wordpress_2fa_failed';
    public const HTTP_WORDPRESS_2FA_REPLAY = 'http_wordpress_2fa_replay';
    public const HTTP_WORDPRESS_IDENTITY_ENUMERATION = 'http_wordpress_identity_enumeration';
    public const HTTP_WORDPRESS_LOGIN_FAILED = 'http_wordpress_login_failed';
    public const HTTP_WORDPRESS_LOGIN_SUCCESS = 'http_wordpress_login_success';
    public const HTTP_XMLRPC = 'http_xmlrpc';
    public const POLICY_CHANGE = 'policy_change';

    /** Prefix for application context mismatches; context_mismatch() builds the full name. */
    public const CONTEXT_MISMATCH_PREFIX = 'http_context_mismatch_';

    /**
     * Stacks Witen_Request_Classifier::application_context_mismatch() can return:
     * the SDK's foreign stacks other than WordPress, then the plugin's own fallbacks.
     */
    public const CONTEXT_MISMATCH_STACKS = [
        'joomla', 'drupal', 'magento', 'laravel', 'django',
        'symfony', 'aspnet', 'java',
    ];

    /** Wire category for a request aimed at another application stack. */
    public static function context_mismatch( string $stack ): string {
        return self::CONTEXT_MISMATCH_PREFIX . $stack;
    }

    /** @return list<string> Every category the plugin can send. */
    public static function all(): array {
        $categories = [
            self::HEADER_SPOOF,
            self::HTTP_404_PROBE,
            self::HTTP_BLOCKED,
            self::HTTP_COMMENT,
            self::HTTP_COMMENT_SPAM,
            self::HTTP_FAKE_CRAWLER,
            self::HTTP_GIT_ACCESS,
            self::HTTP_REGISTRATION_SPAM,
            self::HTTP_USER_REGISTERED,
            self::HTTP_WEBSHELL_PROBE,
            self::HTTP_WORDPRESS_2FA_FAILED,
            self::HTTP_WORDPRESS_2FA_REPLAY,
            self::HTTP_WORDPRESS_IDENTITY_ENUMERATION,
            self::HTTP_WORDPRESS_LOGIN_FAILED,
            self::HTTP_WORDPRESS_LOGIN_SUCCESS,
            self::HTTP_XMLRPC,
            self::POLICY_CHANGE,
        ];
        foreach ( self::CONTEXT_MISMATCH_STACKS as $stack ) {
            $categories[] = self::context_mismatch( $stack );
        }
        return $categories;
    }
}
