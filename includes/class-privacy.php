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
            . '<p>' . esc_html( __( 'Depending on the event, the plugin may send the visitor IP address, event time and category, login outcome, request path and method, response status, user agent, referrer, query information, detection evidence, enforcement outcome, and this site\'s sensor identity, hostname, and plugin version to Witen Labs. The username is sent in two cases only: when an account signs in successfully, and when an account\'s password was correct but the two-factor code that followed was wrong, reused, or locked out. The name typed in a failed sign-in is not sent. Security events are shared only after the operator enrolls this site or explicitly configures its local Warden socket connection. Warden controls onward delivery in socket mode. Malware samples are sent only when the site operator explicitly enables sample submission.', 'witen-blocker' ) ) . '</p>'
            . '<p>' . esc_html( __( 'Witen uses this information to provide security history, detect coordinated attacks, create threat intelligence, and operate the service. Customer-specific allowlists, successful logins, and policy-only blocks are not published as evidence that an address is globally malicious.', 'witen-blocker' ) ) . '</p>'
            . '<p>' . esc_html( __( 'Connected sites report that a comment was posted or held as spam, with the IP address, which form checks matched, and whether a shortcode in it hid HTML behind an escape code, without the commenter\'s name, comment text, or email. Repeated honeypot or shortcode-escape detections from different sensors and customer licenses may contribute an IP address to a separate shared spammer list used for comment moderation. Timing-only checks and existing shared-list matches do not contribute new shared reputation.', 'witen-blocker' ) ) . '</p>'
            . '<p>' . esc_html( __( 'When Witen refuses a spam signup, connected sites report which checks failed (a hidden form field, a username that is a message or a link, a missing or expired form token, or the shared spammer list) with the IP address and browser user agent, but never the username, email address or other form content. Refused signups whose hidden field was filled or whose username was a message may contribute the IP address to the same shared spammer list. To lock out an address that keeps submitting spam signups, the site keeps the times of its recent refusals, under a hash of the address, for up to five minutes.', 'witen-blocker' ) ) . '</p>'
            . '<p>' . esc_html( __( 'So that nobody blocks an administrator by mistake, the site remembers the IP addresses its administrators signed in from, and which administrator used each: the 20 newest, for 30 days. These addresses stay on this site and are deleted when the plugin is uninstalled.', 'witen-blocker' ) ) . '</p>'
            . '<p>' . esc_html( __( 'If the operator enables vulnerability alerts, Witen receives the folder name, version, and active state of each installed plugin and theme, and matches them against known vulnerabilities. On a site connected through Warden, Warden sends the list, with the WordPress and PHP versions, only when package listing is also turned on for the server. Turning the setting off deletes the list Witen holds for the site.', 'witen-blocker' ) ) . '</p>'
            . '<p>' . esc_html( __( 'If the operator enables off-site .htaccess backups, Witen receives encrypted copies of that server configuration file, its checksum and size, and restore results. Witen can decrypt stored backups to return dashboard-requested restores. Disabling the backup setting stops uploads and remote restore processing.', 'witen-blocker' ) ) . '</p>'
            . '<p>' . sprintf(
                /* translators: %s: URL to the Witen privacy policy. */
                __( 'See the <a href="%s">Witen privacy policy</a> for retention, sharing, and privacy-request details.', 'witen-blocker' ),
                esc_url( 'https://witenlabs.com/privacy' )
            ) . '</p>';
    }
}
