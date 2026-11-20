<?php
/**
 * Witen Spam Prevention — honeypot field, JavaScript timestamp challenge,
 * local comment content rules, and IP reputation event reporting.
 *
 * Catches automated comment spam without external API dependencies
 * (no Akismet, no reCAPTCHA). Triggered bots are reported to the
 * collector for network-wide IP reputation scoring.
 *
 * @package Witen
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

require_once __DIR__ . '/class-request-classifier.php';

class Witen_Spam {

    // Option keys.
    const OPTION_ENABLED      = 'witen_comment_spam_enabled';
    const OPTION_SPAM_BLOCKED = 'witen_spam_blocked';
    const OPTION_SPAM_BY_DATE = 'witen_spam_by_date';

    // Hidden field names (innocuous to avoid plugin detection by bots).
    const HONEYPOT_FIELD = 'website_verify';
    const TIMESTAMP_FIELD = 'witen_ts';

    // Timestamp window (seconds).
    const MIN_FORM_TIME = 2;    // reject submissions faster than 2 seconds
    const MAX_FORM_TIME = 86400; // reject if timestamp is more than 1 day old

    // Form reasons the closed witen.comment-spam/v2 Collector schema describes.
    const FORM_REASONS = [ 'honeypot', 'js_timestamp', 'shared_list' ];
    // The one content reason v2 also describes, as a true/false flag only: an
    // exploit payload, not a judgment about the message, so it feeds the shared
    // spammer list. The comment's text never leaves the site.
    const REPORTED_CONTENT_REASONS = [ 'shortcode_escape' ];

    // Local content rules. Their reasons stay on the site, except those in
    // REPORTED_CONTENT_REASONS, which are reported as a flag.
    const CONTENT_COLON_WRAPPED_URL = 'colon_wrapped_url';
    // A shortcode attribute escape that WordPress before 7.1.5 decodes into markup.
    const CONTENT_SHORTCODE_ESCAPE  = 'shortcode_escape';
    const CONTENT_RULE_VERSION      = 2;
    // Larger bodies are not examined at all, rather than truncated: a cut could
    // discard the explanation that makes a pasted link legitimate.
    const MAX_CONTENT_BYTES = 65536;
    const MAX_URL_BYTES     = 2048;

    // Private per-comment record of a Witen spam judgment, written after insertion.
    const JUDGMENT_META    = '_witen_spam_judgment';
    const JUDGMENT_VERSION = 1;
    // Judgments waiting for their insertion within one request.
    const MAX_PENDING = 32;

    // Tags whose text a reader sees as ordinary message text.
    const INLINE_TAGS = [ 'a', 'abbr', 'acronym', 'b', 'big', 'del', 'em', 'i', 'ins', 'mark', 's', 'small', 'span', 'strike', 'strong', 'sub', 'sup', 'u' ];
    // Tags that separate text like whitespace. Every other tag (code, pre,
    // blockquote, q, and anything unknown) makes the content rules abstain.
    const BREAK_TAGS = [ 'br', 'p', 'div' ];

    /**
     * Judgments made in pre_comment_approved, waiting for wp_insert_comment.
     * @var array<int, array{post: int, keys: list<string>, reasons: list<string>, form: list<string>}>
     */
    private static array $pending = [];
    private static int $sequence = 0;
    /** Sequence number of the newest approval call if it produced a judgment, else 0. */
    private static int $latest = 0;
    /** @var array<int, true> Comments whose judgment was finalized in this request. */
    private static array $finalized = [];

    // ----------------------------------------------------------------
    // Hook registration
    // ----------------------------------------------------------------

    /**
     * Whether Witen filters comments for spam. On unless the site owner turns
     * it off, for example to rely on Akismet or another spam filter.
     */
    public static function enabled(): bool {
        return (bool) get_option( self::OPTION_ENABLED, true );
    }

    /**
     * Register the comment hooks unless the site owner turned protection
     * off. Returns whether they were registered. Called from Core.
     */
    public static function register_if_enabled(): bool {
        if ( ! self::enabled() ) {
            return false;
        }
        self::register();
        return true;
    }

    /**
     * Register spam prevention hooks.
     */
    public static function register(): void {
        // Inject honeypot and JS into comment form.
        add_action( 'comment_form_after_fields', [ __CLASS__, 'inject_honeypot' ], 10 );
        add_action( 'comment_form_logged_in_after', [ __CLASS__, 'inject_honeypot' ], 10 );
        add_action( 'wp_enqueue_scripts', [ __CLASS__, 'enqueue_assets' ] );
        add_action( 'comment_form', [ __CLASS__, 'inject_timestamp_field' ], 10 );

        // Check submissions for spam.
        add_filter( 'pre_comment_approved', [ __CLASS__, 'check_approval' ], 10, 2 );
        // Every insertion path (comment form, XML-RPC, core REST) ends in wp_insert_comment;
        // REST never fires comment_post. comment_post stays as a deduplicated fallback.
        add_action( 'wp_insert_comment', [ __CLASS__, 'on_insert_comment' ], 10, 2 );
        add_action( 'comment_post', [ __CLASS__, 'on_comment_post' ], 10, 3 );
        add_action( 'transition_comment_status', [ __CLASS__, 'on_status_change' ], 10, 3 );
    }

    /** Forget judgments held for this request. For tests and long-running workers. */
    public static function reset_request_state(): void {
        self::$pending   = [];
        self::$sequence  = 0;
        self::$latest    = 0;
        self::$finalized = [];
    }

    // ----------------------------------------------------------------
    // Field injection
    // ----------------------------------------------------------------

    /**
     * Inject a hidden honeypot field into the comment form. Bots that
     * auto-fill all fields will populate this. Humans never see it.
     */
    public static function inject_honeypot(): void {
        echo '<div style="position:absolute;left:-9999px;top:-9999px;" aria-hidden="true">';
        echo '<label for="' . esc_attr( self::HONEYPOT_FIELD ) . '">Leave this empty</label>';
        echo '<input type="text" name="' . esc_attr( self::HONEYPOT_FIELD ) . '" id="' . esc_attr( self::HONEYPOT_FIELD ) . '" tabindex="-1" autocomplete="off" value="">';
        echo '</div>';
    }

    /**
     * Inject a hidden timestamp field populated by JavaScript.
     */
    public static function inject_timestamp_field(): void {
        echo '<input type="hidden" name="' . esc_attr( self::TIMESTAMP_FIELD ) . '" id="' . esc_attr( self::TIMESTAMP_FIELD ) . '" value="">';
    }

    /**
     * Enqueue the local timestamp script in the footer, after comment forms.
     */
    public static function enqueue_assets(): void {
        if ( is_single() || is_page() ) {
            wp_enqueue_script( 'witen-comment', plugins_url( 'assets/comment.js', dirname( __DIR__ ) . '/witen-blocker.php' ), [], Witen_Core::PLUGIN_VERSION, true );
        }
    }

    // ----------------------------------------------------------------
    // Spam detection
    // ----------------------------------------------------------------

    /**
     * Check a comment submission for spam signals.
     *
     * Pure helper retained for callers inspecting a comment before submission.
     * WordPress recomputes approval after preprocess_comment, so enforcement
     * uses pre_comment_approved and reporting waits for successful insertion.
     *
     * @param array<string,mixed> $comment_data The comment data array.
     * @return array<string,mixed> Modified comment data.
     */
    public static function check_comment( array $comment_data ): array {
        if ( self::get_reasons( $comment_data ) !== [] ) {
            $comment_data['comment_approved'] = 'spam';
        }
        return $comment_data;
    }

    /**
     * Return form checks and the locally cached shared-list decision. Given
     * comment data, also the local content rules that apply to its type.
     * @param array<string,mixed>|null $comment_data
     * @return list<string>
     */
    public static function get_reasons( ?array $comment_data = null ): array {
        $reasons = [];
        if ( self::is_honeypot_filled() ) {
            $reasons[] = 'honeypot';
        }
        if ( ! self::has_valid_timestamp() ) {
            $reasons[] = 'js_timestamp';
        }
        if ( self::get_core()?->is_shared_comment_spammer() ) {
            $reasons[] = 'shared_list';
        }
        if ( $comment_data !== null && self::content_rules_apply( $comment_data ) ) {
            $reasons = array_merge( $reasons, self::content_reasons( $comment_data ) );
        }
        return $reasons;
    }

    /**
     * Keep WordPress errors and existing spam/trash decisions intact. Never
     * approves anything: the result is the incoming decision or 'spam'.
     * @param int|string|WP_Error $approved
     * @param array<string,mixed> $comment_data
     * @return int|string|WP_Error
     */
    public static function check_approval( $approved, array $comment_data ) {
        if ( is_wp_error( $approved ) || $approved === 'trash' ) {
            self::$latest = 0;
            return $approved;
        }
        $form = self::get_reasons();
        if ( $approved === 'spam' ) {
            // Another filter decided. The form checks are still reported as before;
            // the content rules make no claim on a comment that is already spam.
            if ( $form !== [] ) {
                self::remember( $comment_data, $form, $form );
            } else {
                self::forget( $comment_data );
            }
            return $approved;
        }
        $content = self::content_rules_apply( $comment_data ) ? self::content_reasons( $comment_data ) : [];
        $reasons = array_merge( $form, $content );
        if ( $reasons === [] ) {
            self::forget( $comment_data );
            return $approved;
        }
        self::remember( $comment_data, $reasons, $form );
        return 'spam';
    }

    /**
     * Finalize a judgment once WordPress has stored the comment. Fires for the
     * comment form, XML-RPC, and core REST alike. A failed insertion never gets here.
     * @param int|string $comment_id
     * @param mixed $comment WP_Comment
     */
    public static function on_insert_comment( $comment_id, $comment ): void {
        $id = (int) $comment_id;
        if ( $id <= 0 || isset( self::$finalized[ $id ] ) ) {
            return;
        }
        $fields = is_object( $comment ) ? get_object_vars( $comment ) : ( is_array( $comment ) ? $comment : [] );
        [ $post, $keys ] = self::fingerprint( $fields );
        $entry = self::take( $post, $keys[0] );
        if ( $entry === null || (string) ( $fields['comment_approved'] ?? '' ) !== 'spam' ) {
            // Not judged here (an import, an admin insert, a pingback with no
            // form signal), or a later filter changed the decision.
            return;
        }
        self::finalize( $id, $entry['reasons'], $entry['form'], $fields['comment_author_IP'] ?? '' );
    }

    /**
     * Record confirmed spam only after WordPress has stored the comment. The
     * wp_insert_comment handler normally finalized it already.
     * @param int $comment_id
     * @param int|string $approved
     * @param array<string,mixed> $comment_data
     */
    public static function on_comment_post( $comment_id, $approved, array $comment_data ): void {
        $id = (int) $comment_id;
        if ( isset( self::$finalized[ $id ] ) ) {
            return;
        }
        [ $post, $keys ] = self::fingerprint( $comment_data );
        $entry = self::take( $post, $keys[0] );
        if ( $approved !== 'spam' ) {
            return;
        }
        if ( $entry === null ) {
            $form = self::get_reasons();
            if ( $form === [] ) {
                return;
            }
            $entry = [ 'reasons' => $form, 'form' => $form ];
        }
        self::finalize( $id, $entry['reasons'], $entry['form'], $comment_data['comment_author_IP'] ?? '' );
    }

    /**
     * Whether Witen judged this comment, so Core must not report it again.
     * @param int $comment_id
     * @param mixed $comment_data
     */
    public static function is_judged( int $comment_id, $comment_data ): bool {
        if ( isset( self::$finalized[ $comment_id ] ) ) {
            return true;
        }
        if ( ! is_array( $comment_data ) ) {
            return false;
        }
        [ $post, $keys ] = self::fingerprint( $comment_data );
        foreach ( self::$pending as $entry ) {
            if ( $entry['post'] === $post && in_array( $keys[0], $entry['keys'], true ) ) {
                return true;
            }
        }
        return false;
    }

    /**
     * Count, record, and (for form reasons only) report one stored spam comment.
     * @param list<string> $reasons
     * @param list<string> $form
     * @param mixed $ip
     */
    private static function finalize( int $id, array $reasons, array $form, $ip ): void {
        self::$finalized[ $id ] = true;

        // Form reasons and the reported content flag go to the Collector;
        // other content reasons stay local, and a judgment made only by them
        // sends nothing.
        $reported = array_values( array_unique( array_merge(
            $form,
            array_intersect( $reasons, self::REPORTED_CONTENT_REASONS )
        ) ) );
        if ( $reported !== [] ) {
            self::report_form_spam( $reported );
        }

        self::increment_spam_stats();
        self::record_judgment( $id, $reasons );

        if ( class_exists( 'Witen_Audit_Log' ) ) {
            Witen_Audit_Log::log(
                'comment_spam_blocked',
                sprintf( 'Comment %d was sent to the Spam folder because %s.', $id, self::describe_reasons( $reasons ) ),
                [
                    'severity'   => 'info',
                    'reasons'    => $reasons,
                    'comment_id' => $id,
                    'ip'         => is_string( $ip ) ? $ip : '',
                ]
            );
        }
    }

    /**
     * Report spam in the closed witen.comment-spam/v2 shape: form checks plus
     * the shortcode-escape flag, never the comment's text, author, or email.
     * @param list<string> $reasons
     */
    private static function report_form_spam( array $reasons ): void {
        $core = self::get_core();
        if ( $core !== null ) {
            $ip = $core->get_client_ip();
            $ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
            $core->buffer_event( [
                'source'       => 'wordpress-plugin',
                'category'     => 'http_comment_spam',
                'ip'           => $ip,
                'user_agent'   => $ua,
                'request_uri'  => isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '/',
                'classifier_hits' => [ [
                    'classifier' => 'wordpress_comment_spam',
                    'confidence' => 1.0,
                    'attributes' => [
                        'schema'       => 'witen.comment-spam/v2',
                        'decision'     => 'spam',
                        'honeypot'     => in_array( 'honeypot', $reasons, true ) ? 'true' : 'false',
                        'js_timestamp' => in_array( 'js_timestamp', $reasons, true ) ? 'true' : 'false',
                        'shared_list'  => in_array( 'shared_list', $reasons, true ) ? 'true' : 'false',
                        'shortcode_escape' => in_array( self::CONTENT_SHORTCODE_ESCAPE, $reasons, true ) ? 'true' : 'false',
                    ],
                ] ],
            ] );
        }
    }

    /**
     * Keep the reason codes and rule version with the comment. The comment
     * itself stays the only copy of its text and author.
     * @param list<string> $reasons
     */
    private static function record_judgment( int $id, array $reasons ): void {
        $judgment = wp_json_encode( [
            'version'      => self::JUDGMENT_VERSION,
            'rule_version' => self::CONTENT_RULE_VERSION,
            'reasons'      => array_values( $reasons ),
            'decision'     => 'spam',
        ] );
        if ( is_string( $judgment ) ) {
            update_comment_meta( $id, self::JUDGMENT_META, wp_slash( $judgment ) );
        }
    }

    /**
     * Read a comment's stored judgment, or null if Witen did not judge it.
     * @return array{version: int, rule_version: int, reasons: list<string>, decision: string}|null
     */
    public static function get_judgment( int $comment_id ): ?array {
        $raw = get_comment_meta( $comment_id, self::JUDGMENT_META, true );
        if ( ! is_string( $raw ) || $raw === '' || strlen( $raw ) > 4096 ) {
            return null;
        }
        $data = json_decode( $raw, true );
        if ( ! is_array( $data ) || ( $data['version'] ?? null ) !== self::JUDGMENT_VERSION
            || ! is_int( $data['rule_version'] ?? null ) || ( $data['decision'] ?? null ) !== 'spam'
            || ! is_array( $data['reasons'] ?? null ) || array_values( $data['reasons'] ) !== $data['reasons'] ) {
            return null;
        }
        $reasons = array_values( array_filter( $data['reasons'], 'is_string' ) );
        if ( $reasons === [] || count( $reasons ) !== count( $data['reasons'] ) ) {
            return null;
        }
        return [ 'version' => self::JUDGMENT_VERSION, 'rule_version' => $data['rule_version'], 'reasons' => $reasons, 'decision' => 'spam' ];
    }

    /**
     * Note in the activity log when an owner takes a comment Witen judged out
     * of Spam. The native action is the recovery; nothing is classified again.
     * @param int|string $new_status
     * @param int|string $old_status
     * @param mixed $comment WP_Comment
     */
    public static function on_status_change( $new_status, $old_status, $comment ): void {
        if ( $old_status !== 'spam' || ! in_array( $new_status, [ 'approved', 'unapproved' ], true ) ) {
            return;
        }
        $fields = is_object( $comment ) ? get_object_vars( $comment ) : ( is_array( $comment ) ? $comment : [] );
        $id = isset( $fields['comment_ID'] ) && is_numeric( $fields['comment_ID'] ) ? (int) $fields['comment_ID'] : 0;
        $judgment = $id > 0 ? self::get_judgment( $id ) : null;
        if ( $judgment === null || ! class_exists( 'Witen_Audit_Log' ) ) {
            return;
        }
        Witen_Audit_Log::log(
            'comment_spam_restored',
            sprintf(
                'Comment %d was taken out of the Spam folder and is now %s. Witen had sent it there because %s.',
                $id,
                $new_status === 'approved' ? 'approved' : 'waiting for approval',
                self::describe_reasons( $judgment['reasons'] )
            ),
            [
                'severity'     => 'info',
                'reasons'      => $judgment['reasons'],
                'rule_version' => $judgment['rule_version'],
                'comment_id'   => $id,
            ]
        );
    }

    /**
     * Plain-language reasons for the activity log, joined with an Oxford comma.
     * @param list<string> $reasons
     */
    public static function describe_reasons( array $reasons ): string {
        $known = [
            'honeypot'                      => 'it filled in a hidden field people never see',
            'js_timestamp'                  => 'it was sent too soon after the page loaded, or from a page more than a day old',
            'shared_list'                   => 'its address is on the shared spammer list',
            self::CONTENT_COLON_WRAPPED_URL => 'the whole comment was one link between two colons',
            self::CONTENT_SHORTCODE_ESCAPE  => 'a shortcode in it hid HTML behind an escape code, a WordPress 7.1.5 attack',
        ];
        $parts = [];
        foreach ( $reasons as $reason ) {
            $parts[] = $known[ $reason ] ?? 'it matched the check "' . $reason . '"';
        }
        $count = count( $parts );
        if ( $count === 0 ) {
            return 'it matched a spam check';
        }
        if ( $count === 1 ) {
            return $parts[0];
        }
        if ( $count === 2 ) {
            return $parts[0] . ' and ' . $parts[1];
        }
        $last = array_pop( $parts );
        return implode( ', ', $parts ) . ', and ' . $last;
    }

    // ----------------------------------------------------------------
    // Pending judgments (one per proposed insertion)
    // ----------------------------------------------------------------

    /**
     * The post ID and content hashes that tie an approval to its insertion. The
     * comment form passes slashed data to pre_comment_approved, REST does not,
     * and the stored comment is unslashed, so both forms are kept.
     * @param array<mixed> $data
     * @return array{0: int, 1: non-empty-list<string>}
     */
    private static function fingerprint( array $data ): array {
        $post    = isset( $data['comment_post_ID'] ) && is_numeric( $data['comment_post_ID'] ) ? (int) $data['comment_post_ID'] : 0;
        $content = isset( $data['comment_content'] ) && is_string( $data['comment_content'] ) ? $data['comment_content'] : '';
        $keys    = [ hash( 'sha256', $post . "\n" . $content ) ];
        $unslashed = stripslashes( $content );
        if ( $unslashed !== $content ) {
            $keys[] = hash( 'sha256', $post . "\n" . $unslashed );
        }
        return [ $post, $keys ];
    }

    /**
     * @param array<string,mixed> $data
     * @param list<string> $reasons
     * @param list<string> $form
     */
    private static function remember( array $data, array $reasons, array $form ): void {
        [ $post, $keys ] = self::fingerprint( $data );
        self::drop( $post, $keys );
        $seq = ++self::$sequence;
        self::$pending[ $seq ] = [ 'post' => $post, 'keys' => $keys, 'reasons' => $reasons, 'form' => $form ];
        self::$latest = $seq;
        while ( count( self::$pending ) > self::MAX_PENDING ) {
            unset( self::$pending[ (int) array_key_first( self::$pending ) ] );
        }
    }

    /** @param array<string,mixed> $data */
    private static function forget( array $data ): void {
        [ $post, $keys ] = self::fingerprint( $data );
        self::drop( $post, $keys );
        self::$latest = 0;
    }

    /** @param list<string> $keys */
    private static function drop( int $post, array $keys ): void {
        foreach ( self::$pending as $seq => $entry ) {
            if ( $entry['post'] === $post && array_intersect( $keys, $entry['keys'] ) !== [] ) {
                unset( self::$pending[ $seq ] );
            }
        }
    }

    /**
     * Claim the judgment for one insertion. Core REST filters the content after
     * approval, so the newest approval's judgment also matches its own post.
     * @return array{post: int, keys: list<string>, reasons: list<string>, form: list<string>}|null
     */
    private static function take( int $post, string $key ): ?array {
        foreach ( self::$pending as $seq => $entry ) {
            if ( $entry['post'] === $post && in_array( $key, $entry['keys'], true ) ) {
                unset( self::$pending[ $seq ] );
                if ( self::$latest === $seq ) {
                    self::$latest = 0;
                }
                return $entry;
            }
        }
        if ( self::$latest !== 0 && isset( self::$pending[ self::$latest ] ) && self::$pending[ self::$latest ]['post'] === $post ) {
            $entry = self::$pending[ self::$latest ];
            unset( self::$pending[ self::$latest ] );
            self::$latest = 0;
            return $entry;
        }
        return null;
    }

    // ----------------------------------------------------------------
    // Content rules (pure: no HTTP, DNS, Collector, or author fields)
    // ----------------------------------------------------------------

    /**
     * Whether the content rules apply to this comment. Pingbacks, trackbacks,
     * notes, and other types (such as reviews) are out of scope, as are imports
     * and comments written by someone who can moderate comments.
     * @param array<string,mixed> $comment_data
     */
    public static function content_rules_apply( array $comment_data ): bool {
        $type = $comment_data['comment_type'] ?? '';
        if ( ! is_string( $type ) || ! in_array( $type, [ '', 'comment' ], true ) ) {
            return false;
        }
        if ( self::author_can_moderate( $comment_data ) ) {
            return false;
        }
        return ! ( defined( 'WP_IMPORTING' ) && WP_IMPORTING );
    }

    /**
     * Whether the comment's author is a signed-in user who can moderate comments.
     * A capability check on the account WordPress attached to the comment: the
     * comment form, core REST, and XML-RPC all set user_id from the user core
     * authenticated (0 for a visitor). Only data without a user_id falls back to
     * the current user. Never decided from the author's name or email.
     * @param array<string,mixed> $comment_data
     */
    private static function author_can_moderate( array $comment_data ): bool {
        if ( array_key_exists( 'user_id', $comment_data ) ) {
            $raw = $comment_data['user_id'];
        } elseif ( array_key_exists( 'user_ID', $comment_data ) ) {
            $raw = $comment_data['user_ID'];
        } else {
            $raw = get_current_user_id();
        }
        $user = is_numeric( $raw ) ? (int) $raw : 0;
        return $user > 0 && user_can( $user, 'moderate_comments' );
    }

    /**
     * Local content reasons for a comment body. Deterministic; reads only
     * comment_content, never the author's name, email, or website.
     * @param mixed $comment_data
     * @return list<string>
     */
    public static function content_reasons( $comment_data ): array {
        if ( ! is_array( $comment_data ) ) {
            return [];
        }
        $content = $comment_data['comment_content'] ?? null;
        if ( ! is_string( $content ) ) {
            return [];
        }
        $reasons = self::is_colon_wrapped_url( $content ) ? [ self::CONTENT_COLON_WRAPPED_URL ] : [];
        if ( self::has_shortcode_escape( $content ) ) {
            $reasons[] = self::CONTENT_SHORTCODE_ESCAPE;
        }
        return $reasons;
    }

    /** The REST controller passes raw text. Only form and XML-RPC text may need unslashing. */
    private static function has_shortcode_escape( string $content ): bool {
        $rest = function_exists( 'wp_is_rest_endpoint' )
            ? wp_is_rest_endpoint()
            : defined( 'REST_REQUEST' ) && REST_REQUEST;
        return Witen_Request_Classifier::has_shortcode_escape_injection( $content )
            || ( ! $rest && Witen_Request_Classifier::has_shortcode_escape_injection( wp_unslash( $content ) ) );
    }

    /**
     * True when the whole visible message is one absolute http(s) URL with one
     * colon at each end, as in ":https://example.test/?p=1:". Order: decode HTML
     * entities once, extract visible text, normalize whitespace, then require a
     * full match. Code, preformatted, and quoted text make the rule abstain.
     */
    public static function is_colon_wrapped_url( string $content ): bool {
        if ( strlen( $content ) > self::MAX_CONTENT_BYTES ) {
            return false;
        }
        $visible = self::visible_text( html_entity_decode( $content, ENT_QUOTES | ENT_HTML5, 'UTF-8' ) );
        if ( $visible === null ) {
            return false;
        }
        // With the u modifier, malformed UTF-8 makes preg_replace return null.
        $text = preg_replace( '/[\s\p{Z}]+/u', ' ', $visible );
        if ( ! is_string( $text ) ) {
            return false;
        }
        $text = trim( $text, ' ' );
        if ( strlen( $text ) < 3 || $text[0] !== ':' || substr( $text, -1 ) !== ':' ) {
            return false;
        }
        return self::is_absolute_http_url( trim( substr( $text, 1, -1 ), ' ' ) );
    }

    /**
     * Visible text of a comment's HTML, or null when it contains anything the
     * content rules do not judge: code or quotations, unknown or malformed tags,
     * HTML comments, or a stray "<". One linear pass; no backtracking regex.
     */
    private static function visible_text( string $html ): ?string {
        $out    = '';
        $length = strlen( $html );
        $offset = 0;
        while ( $offset < $length ) {
            $open = strpos( $html, '<', $offset );
            if ( $open === false ) {
                $out .= substr( $html, $offset );
                break;
            }
            $out .= substr( $html, $offset, $open - $offset );
            $tag = self::parse_tag( $html, $open );
            if ( $tag === null ) {
                return null;
            }
            if ( in_array( $tag[0], self::BREAK_TAGS, true ) ) {
                $out .= ' ';
            } elseif ( ! in_array( $tag[0], self::INLINE_TAGS, true ) ) {
                return null;
            }
            $offset = $tag[1];
        }
        return $out;
    }

    /**
     * Parse one tag starting at $open: its lowercase name and the offset after
     * its ">". Quoted attribute values may contain ">"; slashed quotes from the
     * comment form are ordinary characters followed by a quote.
     * @return array{0: string, 1: int}|null
     */
    private static function parse_tag( string $html, int $open ): ?array {
        $length = strlen( $html );
        $index  = $open + 1;
        if ( $index < $length && $html[ $index ] === '/' ) {
            $index++;
        }
        $start = $index;
        while ( $index < $length && ctype_alnum( $html[ $index ] ) ) {
            $index++;
        }
        if ( $index === $start || ! ctype_alpha( $html[ $start ] ) || $index >= $length
            || strpos( " \t\n\r\f/>", $html[ $index ] ) === false ) {
            return null;
        }
        $name  = strtolower( substr( $html, $start, $index - $start ) );
        $quote = '';
        for ( ; $index < $length; $index++ ) {
            $char = $html[ $index ];
            if ( $quote !== '' ) {
                if ( $char === $quote ) {
                    $quote = '';
                }
            } elseif ( $char === '"' || $char === "'" ) {
                $quote = $char;
            } elseif ( $char === '>' ) {
                return [ $name, $index + 1 ];
            } elseif ( $char === '<' ) {
                return null;
            }
        }
        return null;
    }

    /**
     * Local syntax check of an absolute http(s) URL; never fetched or resolved.
     * Colons inside it (port, IPv6 literal, path, query) are its own.
     */
    public static function is_absolute_http_url( string $url ): bool {
        if ( $url === '' || strlen( $url ) > self::MAX_URL_BYTES
            || preg_match( '/[\s\p{Z}\p{Cc}\p{Cf}]/u', $url ) !== 0
            || substr( $url, -1 ) === ':'
            || preg_match( '#\Ahttps?://#i', $url ) !== 1 ) {
            return false;
        }
        $rest      = substr( $url, (int) strpos( $url, '//' ) + 2 );
        $authority = substr( $rest, 0, strcspn( $rest, '/?#' ) );
        $at        = strrpos( $authority, '@' );
        if ( $at !== false ) {
            $authority = substr( $authority, $at + 1 );
        }
        if ( $authority === '' ) {
            return false;
        }
        if ( $authority[0] === '[' ) {
            $close = strpos( $authority, ']' );
            if ( $close === false ) {
                return false;
            }
            $host = substr( $authority, 1, $close - 1 );
            $zone = strpos( $host, '%' );
            if ( $zone !== false ) {
                $host = substr( $host, 0, $zone );
            }
            if ( filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) === false ) {
                return false;
            }
            $after = substr( $authority, $close + 1 );
            if ( $after === '' ) {
                return true;
            }
            return $after[0] === ':' && self::is_port( substr( $after, 1 ) );
        }
        $colon = strpos( $authority, ':' );
        $host  = $colon === false ? $authority : substr( $authority, 0, $colon );
        if ( $host === '' || preg_match( '/[\[\]\\\\<>"\'`{}|^%]/', $host ) !== 0 || preg_match( '/[\p{L}\p{N}]/u', $host ) !== 1 ) {
            return false;
        }
        return $colon === false || self::is_port( substr( $authority, $colon + 1 ) );
    }

    private static function is_port( string $port ): bool {
        return preg_match( '/\A[0-9]{1,5}\z/', $port ) === 1 && (int) $port <= 65535;
    }

    // ----------------------------------------------------------------
    // Detection helpers
    // ----------------------------------------------------------------

    /**
     * Check if the honeypot field was filled in.
     *
     * @return bool True if the hidden field is non-empty (bot detected).
     */
    public static function is_honeypot_filled(): bool {
        // The public WordPress comment form has no reliable user-session nonce; this field is detection-only and does not mutate state.
        // phpcs:disable WordPress.Security.NonceVerification.Missing
        $value = isset( $_POST[ self::HONEYPOT_FIELD ] ) ? sanitize_text_field( wp_unslash( $_POST[ self::HONEYPOT_FIELD ] ) ) : '';
        // phpcs:enable WordPress.Security.NonceVerification.Missing
        return trim( (string) $value ) !== '';
    }

    /**
     * Check if the JavaScript timestamp is valid.
     * Returns true if the form was filled between MIN_FORM_TIME and MAX_FORM_TIME
     * seconds after page load.
     *
     * @return bool
     */
    public static function has_valid_timestamp(): bool {
        // phpcs:ignore WordPress.Security.NonceVerification.Missing
        $raw = isset( $_POST[ self::TIMESTAMP_FIELD ] ) ? sanitize_text_field( wp_unslash( $_POST[ self::TIMESTAMP_FIELD ] ) ) : '';
        if ( $raw === '' ) {
            // JavaScript may be disabled or unavailable for a real visitor.
            return true;
        }

        $js_ms = (int) $raw;
        if ( $js_ms <= 0 ) {
            return true; // Invalid but not clearly spam — let honeypot catch it.
        }

        $js_sec = (int) ( $js_ms / 1000 );
        $server_sec = time();
        $elapsed = $server_sec - $js_sec;

        return $elapsed >= self::MIN_FORM_TIME && $elapsed <= self::MAX_FORM_TIME;
    }

    // ----------------------------------------------------------------
    // Spam stats
    // ----------------------------------------------------------------

    /**
     * Increment the spam block counter and per-date stats.
     */
    private static function increment_spam_stats(): void {
        $total = (int) get_option( self::OPTION_SPAM_BLOCKED, 0 );
        update_option( self::OPTION_SPAM_BLOCKED, $total + 1, false );

        $date_key = gmdate( 'Y-m-d' );
        $by_date = get_option( self::OPTION_SPAM_BY_DATE, [] );
        if ( ! is_array( $by_date ) ) {
            $by_date = [];
        }
        if ( ! isset( $by_date[ $date_key ] ) ) {
            $by_date[ $date_key ] = 0;
        }
        $by_date[ $date_key ]++;
        $by_date = Witen_Core::newest_days( $by_date, Witen_Core::DAILY_COUNT_DAYS );
        update_option( self::OPTION_SPAM_BY_DATE, $by_date, false );
    }

    /**
     * Get total spam comments blocked.
     *
     * @return int
     */
    public static function get_total_blocked(): int {
        return (int) get_option( self::OPTION_SPAM_BLOCKED, 0 );
    }

    /**
     * Get per-date spam block counts.
     *
     * @return array<string,int> Date => count.
     */
    public static function get_blocks_by_date(): array {
        $data = get_option( self::OPTION_SPAM_BY_DATE, [] );
        return is_array( $data ) ? $data : [];
    }

    /**
     * Get the Core singleton, or null if not yet loaded.
     *
     * @return Witen_Core|null
     */
    private static function get_core() {
        if ( ! class_exists( 'Witen_Core' ) ) {
            return null;
        }
        return Witen_Core::get_instance();
    }
}
