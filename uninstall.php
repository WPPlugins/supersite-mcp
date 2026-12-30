<?php
/**
 * Runs when SuperSite MCP is deleted from the Plugins screen.
 *
 * Removes the plugin's settings, the API activity log table, its rate-limit
 * counters and the MU bridge. Backups in WPRC_BACKUP_DIR are kept: that
 * folder is chosen by the site owner and lies outside the web root.
 *
 * @package SuperSite MCP
 */

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

require_once plugin_dir_path(__FILE__) . 'includes/class-paths.php';

// An unused directory copy does not own standalone or network data.
if (is_multisite() || get_option('wp_remote_control_directory_owner') !== 'supersite-mcp'
    || file_exists(path_join(WPRC_Paths::plugins(), 'wp-remote-control-admin-plugin/wp-remote-control-admin-plugin.php'))) {
    return;
}

function wprc_directory_uninstall_site()
{
    global $wpdb;

    wp_clear_scheduled_hook('wprc_ai_cleanup');
    wp_clear_scheduled_hook('wprc_expire_key_reviews');
    $wpdb->query($wpdb->prepare("DELETE FROM %i WHERE option_name LIKE %s", $wpdb->options, $wpdb->esc_like('wp_remote_control_review_') . '%'));
    $wpdb->query($wpdb->prepare('DROP TABLE IF EXISTS %i', $wpdb->prefix . 'wprc_ai'));
    $options = array(
        'wprc_ai_owner',
        'wp_remote_control_api_key',
        'wp_remote_control_key_owner',
        'wp_remote_control_key_binding',
        'wp_remote_control_key_expires',
        'wp_remote_control_write_enabled',
        'wp_remote_control_modules',
        'wp_remote_control_write_modules',
        'wp_remote_control_schema_version',
        'wp_remote_control_directory_owner',
    );
    foreach ($options as $option) {
        delete_option($option);
    }

    $wpdb->query($wpdb->prepare('DROP TABLE IF EXISTS %i', $wpdb->prefix . 'remote_control_logs'));

    // Clear named entries from persistent caches as well as the database.
    foreach (['wprc_denials','wprc_failed_alert','wprc_log_unavailable','wprc_logs_pruned'] as $name) {
        delete_transient($name);
    }
    // Per-address rate-limit entries in an external cache expire on their own.
    $wpdb->query($wpdb->prepare(
        "DELETE FROM %i WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->options,
        $wpdb->esc_like('_transient_wprc_') . '%',
        $wpdb->esc_like('_transient_timeout_wprc_') . '%'
    ));
}

wprc_directory_uninstall_site();

// Deactivation already removes the bridge; this covers sites where the
// file was left behind by an older version. Only a file this plugin wrote
// is deleted.
$wprc_bridge = WPRC_Paths::legacy_bridge();
if (is_file($wprc_bridge)) {
    $wprc_head = (string) file_get_contents($wprc_bridge, false, null, 0, 512);
    if (strpos($wprc_head, 'WordPress Remote Control - MU Plugin Bridge') !== false) {
        wp_delete_file($wprc_bridge);
    }
}
