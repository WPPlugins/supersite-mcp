<?php
defined('ABSPATH') || exit;

/** Resolve the local paths used by PHP, even if the upgrader uses FTP. */
final class WPRC_Paths
{
    private static function filesystem(): WP_Filesystem_Direct
    {
        static $local;
        if (!isset($local)) {
            // Use only the path getters. Do not replace the site's global filesystem.
            if (!class_exists('WP_Filesystem_Base')) {
                require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-base.php';
            }
            if (!class_exists('WP_Filesystem_Direct')) {
                require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';
            }
            $local = new WP_Filesystem_Direct(null);
        }
        return $local;
    }

    public static function core(): string
    {
        return self::filesystem()->abspath();
    }

    public static function content(): string
    {
        return untrailingslashit(self::filesystem()->wp_content_dir());
    }

    public static function plugins(): string
    {
        return untrailingslashit(self::filesystem()->wp_plugins_dir());
    }

    public static function mu_plugins(): string
    {
        // WordPress has no MU directory getter. Protect even an empty, relocated folder.
        return untrailingslashit(wp_normalize_path(WPMU_PLUGIN_DIR));
    }

    public static function legacy_bridge(): string
    {
        return path_join(self::mu_plugins(), 'wp-remote-control-mu-bridge.php');
    }
}
