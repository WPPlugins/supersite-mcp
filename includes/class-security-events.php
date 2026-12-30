<?php
/** Minimal site-local records, independent of the disposable OAuth store. */
defined('ABSPATH') || exit;

final class WPRC_Security_Events
{
    public static function record($event, $tool = '', $grant = [], $args = [])
    {
        $detail = [$event];
        if ($tool !== '') {
            $detail[] = sanitize_key($tool);
        }
        if (!empty($grant['id'])) {
            $detail[] = 'connection ' . substr(hash('sha256', $grant['id']), 0, 12);
        }
        if (!empty($grant['owner'])) {
            $detail[] = 'owner #' . absint($grant['owner']);
        }
        foreach (['id','post_id','user_id','comment_id','term_id'] as $field) {
            if (!empty($args[$field]) && is_numeric($args[$field])) {
                $detail[] = $field . ' ' . absint($args[$field]);
            }
        }
        // Record only an installed plugin identifier from a validated action.
        if (in_array($event, ['Requested','Declined','Approved','Completed'], true)
            && in_array($tool, ['activate_plugin','deactivate_plugin','update_plugin'], true)
            && isset($args['plugin']) && is_string($args['plugin'])) {
            $detail[] = substr(plugin_basename($args['plugin']), 0, 200);
        }
        WPRC_Core_API::append_log([
            'action'=>'security_event', 'endpoint'=>'local', 'method'=>'EVENT',
            'response_message'=>implode(' · ', $detail),
        ]);
    }

    public static function denied($channel)
    {
        $now = time();
        $count = get_transient('wprc_denials');
        if (!$count || $count['until'] <= $now) {
            $count = ['until'=>$now + 600, 'n'=>0];
        }
        // Bound log volume. A local warning is a signal, never an access decision.
        if ($count['n'] >= 5) {
            return;
        }
        ++$count['n'];
        set_transient('wprc_denials', $count, max(1, $count['until'] - $now));
        self::record('Authentication failed', $channel);
        if ($count['n'] === 5) {
            set_transient('wprc_failed_alert', $now, DAY_IN_SECONDS);
            self::record('Repeated authentication failures');
            do_action('wprc_security_alert', 'repeated_authentication_failures', $now);
        }
    }

    public static function notice()
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        if (get_transient('wprc_log_unavailable')) {
            echo '<div class="notice notice-error"><p>SuperSite MCP could not save a security event. Check database access.</p></div>';
        }
        if (get_transient('wprc_failed_alert')) {
            echo '<div class="notice notice-warning"><p>SuperSite MCP recorded five failed credentials in ten minutes. Review Settings → SuperSite MCP and check for expired or unfamiliar connections.</p></div>';
        }
    }

    public static function render()
    {
        global $wpdb;
        $events = $wpdb->get_results($wpdb->prepare(
            "SELECT timestamp, response_message FROM %i WHERE action = 'security_event' ORDER BY id DESC LIMIT 30",
            $wpdb->prefix . 'remote_control_logs'
        ));
        $unavailable = $wpdb->last_error || !is_array($events);
        echo '<section class="wprc-card"><h2>Remote access</h2><p>Stop all apps and pause the API key. Pending approvals are cancelled. Reconnect apps and replace any compromised key before assigning it again.</p>';
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field('wprc_stop_remote');
        echo '<input type="hidden" name="action" value="wprc_stop_remote"><button class="button">Stop all remote access</button></form>';
        if ($unavailable) {
            echo '<p>Security history unavailable. Check database access.</p>';
        } elseif ($events) {
            echo '<details><summary>Recent security events (UTC)</summary><ul>';
            foreach ($events as $entry) {
                echo '<li>' . esc_html($entry->timestamp . ' · ' . $entry->response_message) . '</li>';
            }
            echo '</ul></details>';
        }
        echo '</section>';
    }
}
