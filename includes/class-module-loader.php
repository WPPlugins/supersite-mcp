<?php
/**
 * SuperSite MCP - Module Loader
 *
 * Loads enabled modules based on user settings.
 *
 * @package SuperSite MCP
 */

if (!defined('ABSPATH')) {
    exit;
}

class WPRC_Module_Loader
{
    private $core;
    private $modules_dir;

    /**
     * Available modules registry
     * Each module: slug => [file, class, label, description, tier, default,
     * route, writes]. route is the module's REST route under
     * wp-remote-control/v1; writes says whether it has any route method
     * that changes the site.
     *
     * Tiers group modules by what they can do: 2 everyday content and site
     * information, 3 site administration (accounts, code, scheduled jobs),
     * 4 high-risk (server files, full backups, heavy scans). Defaults are
     * unchanged from earlier versions so upgrading never switches a module
     * on or off.
     */
    private static $available_modules = array(
        'content' => array(
            'file' => 'mod-content.php',
            'class' => 'WPRC_Module_Content',
            'label' => 'Content Management',
            'description' => 'Create, read, update, and delete posts and pages',
            'tier' => 2,
            'default' => true,
            'route' => 'posts',
            'writes' => true,
        ),
        'users' => array(
            'file' => 'mod-users.php',
            'class' => 'WPRC_Module_Users',
            'label' => 'User Management',
            'description' => 'Create, read, update, and delete WordPress users',
            'tier' => 3,
            'default' => true,
            'route' => 'users',
            'writes' => true,
        ),
        'plugins' => array(
            'file' => 'mod-plugins.php',
            'class' => 'WPRC_Module_Plugins',
            'label' => 'Plugin Management',
            'description' => 'List, activate, deactivate, and delete plugins',
            'tier' => 3,
            'default' => true,
            'route' => 'plugins',
            'writes' => true,
        ),
        'themes' => array(
            'file' => 'mod-themes.php',
            'class' => 'WPRC_Module_Themes',
            'label' => 'Theme Management',
            'description' => 'List, activate, and delete themes',
            'tier' => 3,
            'default' => true,
            'route' => 'themes',
            'writes' => true,
        ),
        'system' => array(
            'file' => 'mod-system.php',
            'class' => 'WPRC_Module_System',
            'label' => 'System Information',
            'description' => 'View system info and the debug log',
            'tier' => 2,
            'default' => true,
            'route' => 'system',
            'writes' => false,
        ),
        'options' => array(
            'file' => 'mod-options.php',
            'class' => 'WPRC_Module_Options',
            'label' => 'Options Management',
            'description' => 'Read and update a restricted allowlist of non-secret options',
            'tier' => 2,
            'default' => false,
            'route' => 'options',
            'writes' => true,
        ),
        'cron' => array(
            'file' => 'mod-cron.php',
            'class' => 'WPRC_Module_Cron',
            'label' => 'Cron Management',
            'description' => 'View, run, and delete scheduled cron jobs',
            'tier' => 3,
            'default' => true,
            'route' => 'cron',
            'writes' => true,
        ),
        'taxonomies' => array(
            'file' => 'mod-taxonomies.php',
            'class' => 'WPRC_Module_Taxonomies',
            'label' => 'Taxonomy Management',
            'description' => 'Manage categories, tags, and custom taxonomies',
            'tier' => 2,
            'default' => true,
            'route' => 'taxonomies',
            'writes' => true,
        ),
        'comments' => array(
            'file' => 'mod-comments.php',
            'class' => 'WPRC_Module_Comments',
            'label' => 'Comment Management',
            'description' => 'Manage comments across your site',
            'tier' => 2,
            'default' => true,
            'route' => 'comments',
            'writes' => true,
        ),
        'menus' => array(
            'file' => 'mod-menus.php',
            'class' => 'WPRC_Module_Menus',
            'label' => 'Menu Management',
            'description' => 'Manage navigation menus and menu items',
            'tier' => 2,
            'default' => true,
            'route' => 'menus',
            'writes' => true,
        ),
        'media' => array(
            'file' => 'mod-media.php',
            'class' => 'WPRC_Module_Media',
            'label' => 'Media Management',
            'description' => 'Upload, update, and delete media files',
            'tier' => 2,
            'default' => true,
            'route' => 'media',
            'writes' => true,
        ),
        'updates' => array(
            'file' => 'mod-updates.php',
            'class' => 'WPRC_Module_Updates',
            'label' => 'Updates Management',
            'description' => 'Check and apply WordPress, plugin, and theme updates',
            'tier' => 3,
            'default' => true,
            'route' => 'updates',
            'writes' => true,
        ),
        'cache' => array(
            'file' => 'mod-cache.php',
            'class' => 'WPRC_Module_Cache',
            'label' => 'Cache Management',
            'description' => 'View cache info and clear caches',
            'tier' => 2,
            'default' => true,
            'route' => 'cache',
            'writes' => true,
        ),
        'logs' => array(
            'file' => 'mod-logs.php',
            'class' => 'WPRC_Module_Logs',
            'label' => 'API Logs',
            'description' => 'View API activity logs (clearing them is done in wp-admin)',
            'tier' => 2,
            'default' => true,
            'route' => 'logs',
            'writes' => false,
        ),
        'files' => array(
            'file' => 'mod-files.php',
            'class' => 'WPRC_Module_Files',
            'label' => 'File Viewer',
            'description' => 'Read-only: list folders and read text, log, JSON, CSS and Markdown files under wp-content',
            'tier' => 4,
            'default' => false,
            'route' => 'files',
            'writes' => false,
        ),
        'database' => array(
            'file' => 'mod-database.php',
            'class' => 'WPRC_Module_Database',
            'label' => 'Database Overview',
            'description' => 'Read-only: table count and sizes (no SQL queries)',
            'tier' => 2,
            'default' => false,
            'route' => 'database',
            'writes' => false,
        ),
        'backups' => array(
            'file' => 'mod-backups.php',
            'class' => 'WPRC_Module_Backups',
            'label' => 'Backup Operations',
            'description' => 'Create and download backups, and restore database backups',
            'tier' => 4,
            'default' => false,
            'route' => 'backups',
            'writes' => true,
        ),
        'security' => array(
            'file' => 'mod-security.php',
            'class' => 'WPRC_Module_Security',
            'label' => 'Security Checks',
            'description' => 'Read-only security checks with a score and recommendations',
            'tier' => 2,
            'default' => false,
            'route' => 'security',
            'writes' => false,
        ),
        'wordfence' => array(
            'file' => 'mod-wordfence.php',
            'class' => 'WPRC_Module_Wordfence',
            'label' => 'Wordfence Scan Results',
            'description' => 'Read-only: the most recent Wordfence scan outcome and its open findings (never starts scans or changes Wordfence)',
            'tier' => 2,
            'default' => false,
            'route' => 'wordfence',
            'writes' => false,
        ),
        'malware' => array(
            'file' => 'mod-malware.php',
            'class' => 'WPRC_Module_Malware',
            'label' => 'Malware Scanning',
            'description' => 'Scan files for malware and security threats',
            'tier' => 4,
            'default' => false,
            'route' => 'malware',
            'writes' => false,
        ),
    );

    public function __construct($core)
    {
        $this->core = $core;
        $this->modules_dir = plugin_dir_path(__FILE__) . 'modules/';
    }

    /**
     * Get all available modules with their metadata
     */
    public static function get_available_modules()
    {
        return self::$available_modules;
    }

    /**
     * Get the list of currently enabled module slugs
     */
    public static function get_enabled_modules()
    {
        $saved = get_option('wp_remote_control_modules', null);

        // First run: use defaults
        if ($saved === null) {
            $defaults = array();
            foreach (self::$available_modules as $slug => $meta) {
                if ($meta['default']) {
                    $defaults[] = $slug;
                }
            }
            return $defaults;
        }

        return (array) $saved;
    }

    /**
     * Check if a specific module is enabled
     */
    public static function is_module_enabled($slug)
    {
        return in_array($slug, self::get_enabled_modules(), true);
    }

    /**
     * Slugs of the modules allowed to make changes while remote changes
     * are on. An administrator must explicitly opt each module in.
     */
    public static function get_write_modules()
    {
        return (array) get_option('wp_remote_control_write_modules', []);
    }

    public static function module_allows_writes($slug)
    {
        return isset(self::$available_modules[$slug])
            && self::$available_modules[$slug]['writes']
            && in_array($slug, self::get_write_modules(), true);
    }

    /**
     * The module that owns a REST route such as
     * "/wp-remote-control/v1/posts", or null for core routes.
     */
    public static function module_for_route($route)
    {
        $prefix = '/wp-remote-control/v1/';
        if (stripos((string) $route, $prefix) !== 0) {
            return null;
        }
        $endpoint = strtolower(untrailingslashit(substr($route, strlen($prefix))));
        foreach (self::$available_modules as $slug => $meta) {
            if ($meta['route'] === $endpoint) {
                return $slug;
            }
        }
        return null;
    }

    /**
     * Load all enabled modules and register them with the core API
     */
    public function load_modules()
    {
        if (is_multisite() || !defined('WPRC_PLUGIN_DIR')) {
            return;
        }
        $enabled = self::get_enabled_modules();

        foreach ($enabled as $slug) {
            if (!isset(self::$available_modules[$slug])) {
                continue;
            }

            $meta = self::$available_modules[$slug];
            $file = $this->modules_dir . $meta['file'];

            if (!file_exists($file)) {
                continue;
            }

            require_once $file;

            if (!class_exists($meta['class'])) {
                continue;
            }

            $instance = new $meta['class']();
            $this->core->register_module($slug, $instance);
        }
    }
}
