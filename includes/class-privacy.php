<?php
/**
 * Suggested privacy-policy text for WordPress site owners.
 *
 * @package Witen
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class Witen_Privacy {
    public static function register(): void {
        if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
            return;
        }
        wp_add_privacy_policy_content(
            __( 'Witen Blocker', 'witen-blocker' ),
            wp_kses_post( self::suggested_text() )
        );
    }

    public static function suggested_text(): string {
        return '<p>' . esc_html( __( 'This site uses Witen Blocker to detect abusive requests, credential attacks, suspicious file activity, and successful logins that may help identify an account compromise.', 'witen-blocker' ) ) . '</p>'
            . '<p>' . esc_html( __( 'Depending on the event, the plugin may send the visitor IP address, event time and category, login outcome and sometimes username, request path and method, response status, user agent, referrer, query information, detection evidence, enforcement outcome, and this site\'s sensor identity, hostname, and plugin version to Witen Labs. Security events are shared only after the operator enrolls this site or explicitly configures its local Warden socket connection. Warden controls onward delivery in socket mode. Malware samples are sent only when the site operator explicitly enables sample submission.', 'witen-blocker' ) ) . '</p>'
            . '<p>' . esc_html( __( 'Witen uses this information to provide security history, detect coordinated attacks, create threat intelligence, and operate the service. Customer-specific allowlists, successful logins, and policy-only blocks are not published as evidence that an address is globally malicious.', 'witen-blocker' ) ) . '</p>'
            . '<p>' . esc_html( __( 'Connected comment spam reports include which form checks matched, without comment text or email. Repeated honeypot detections from different sensors and customer licenses may contribute an IP address to a separate shared spammer list used for comment moderation. Timing-only checks and existing shared-list matches do not contribute new shared reputation.', 'witen-blocker' ) ) . '</p>'
            . '<p>' . esc_html( __( 'If the operator enables vulnerability alerts, Witen receives the folder name, version, and active state of each installed plugin and theme, and matches them against known vulnerabilities. On a site connected through Warden, Warden sends the list, with the WordPress and PHP versions, only when package listing is also turned on for the server. Turning the setting off deletes the list Witen holds for the site.', 'witen-blocker' ) ) . '</p>'
            . '<p>' . esc_html( __( 'If the operator enables off-site .htaccess backups, Witen receives encrypted copies of that server configuration file, its checksum and size, and restore results. Witen can decrypt stored backups to return dashboard-requested restores. Disabling the backup setting stops uploads and remote restore processing.', 'witen-blocker' ) ) . '</p>'
            . '<p>' . sprintf(
                /* translators: %s: URL to the Witen privacy policy. */
                __( 'See the <a href="%s">Witen privacy policy</a> for retention, sharing, and privacy-request details.', 'witen-blocker' ),
                esc_url( 'https://witenlabs.com/privacy' )
            ) . '</p>';
    }
}
