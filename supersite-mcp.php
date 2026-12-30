<?php
/**
 * Plugin Name: SuperSite MCP
 * Description: Connect Claude or Codex to your WordPress site. Choose what each app can read and approve its changes in WordPress.
 * Version: 2.9.6
 * Author: WPGeared
 * Author URI: https://wpgeared.com/
 * Requires at least: 6.6
 * Requires PHP: 8.1
 * License: MIT
 * License URI: https://opensource.org/license/mit
 * Text Domain: supersite-mcp
 *
 * Code, lightning mark and original guide illustrations: MIT (LICENSE.txt).
 * Outfit font: SIL Open Font License 1.1 (assets/guide/outfit-license.txt).
 *
 * @package SuperSite MCP
 */

// Prevent direct access
if (!defined('ABSPATH')) {
    exit;
}

// Do not initialize REST routes or touch the database during wp-config setup.
if (defined('WP_SETUP_CONFIG') && WP_SETUP_CONFIG) {
    return;
}

// The standalone releases use the same class names and database settings.
if (class_exists('WPRC_Core_API', false) || in_array('super-site-control/super-site-control.php', (array) get_option('active_plugins', []), true) || in_array('wp-remote-control-admin-plugin/wp-remote-control-admin-plugin.php', (array) get_option('active_plugins', []), true)) {
    register_activation_hook(__FILE__, static function () {
        wp_die('Deactivate the previous standalone copy and remove its legacy emergency loader before activating this version.');
    });
    add_action('admin_notices', static function () {
        if (get_current_screen() && get_current_screen()->id === 'plugins' && current_user_can('activate_plugins')) {
            echo '<div class="notice notice-warning"><p>SuperSite MCP found an older copy or emergency loader. Deactivate the old copy first.</p></div>';
        }
    });
    return;
}

// Shared network resources cannot be authorized by a single site administrator.
if (is_multisite()) {
    add_action('admin_notices', static function () {
        if (get_current_screen() && get_current_screen()->id === 'plugins' && current_user_can('manage_options')) {
            echo '<div class="notice notice-warning"><p>SuperSite MCP is disabled on multisite networks. Use a single WordPress installation.</p></div>';
        }
    });
    return;
}

define('WPRC_PLUGIN_FILE', __FILE__);
define('WPRC_PLUGIN_DIR', plugin_dir_path(WPRC_PLUGIN_FILE));
define('WPRC_PLUGIN_VERSION', '2.9.6');

// Load core files
require_once WPRC_PLUGIN_DIR . 'includes/class-paths.php';
require_once WPRC_PLUGIN_DIR . 'includes/class-key-review.php';
require_once WPRC_PLUGIN_DIR . 'includes/class-security-events.php';
require_once WPRC_PLUGIN_DIR . 'includes/class-backup-crypto.php';
add_action('admin_notices', [WPRC_Security_Events::class, 'notice']);
WPRC_Key_Review::hooks();
register_deactivation_hook(__FILE__, [WPRC_Key_Review::class, 'unbind']);
require_once WPRC_PLUGIN_DIR . 'includes/class-core-api.php';
require_once WPRC_PLUGIN_DIR . 'includes/class-module-loader.php';
require_once WPRC_PLUGIN_DIR . 'includes/class-ai.php';
register_deactivation_hook(__FILE__, array('WPRC_AI', 'deactivate'));

register_activation_hook(__FILE__, array('WPRC_Core_API', 'install_schema'));
// Deactivating must actually turn remote access off, so take the MU bridge
// with it.
register_deactivation_hook(__FILE__, array('WPRC_Directory_Admin', 'remove_mu_bridge'));

class WPRC_Directory_Admin
{
    private $core;
    private $settings_hook = '';

    public function __construct()
    {
        // Initialize core API
        $this->core = new WPRC_Core_API();

        // Load enabled modules
        $loader = new WPRC_Module_Loader($this->core);
        $loader->load_modules();
        new WPRC_AI($this->core);

        // Admin hooks
        add_action('admin_menu', array($this, 'add_settings_menu'));
        add_action('admin_init', array($this, 'register_settings'));
        add_action('admin_init', array($this, 'run_migrations'), 5);
        add_action('admin_enqueue_scripts', array($this, 'enqueue_admin_assets'));
        add_filter('plugin_action_links_' . plugin_basename(__FILE__), array($this, 'add_settings_link'));

        // The API log can only be cleared here, never over the API.
        add_action('admin_post_wprc_clear_logs', array($this, 'handle_clear_logs'));
        add_action('admin_post_wprc_remove_api_key', array($this, 'handle_remove_api_key'));
    }

    public function add_settings_menu()
    {
        $this->settings_hook = add_options_page(
            'SuperSite MCP',
            'SuperSite MCP',
            'manage_options',
            'wp-remote-control',
            array($this, 'render_settings_page')
        );
    }

    /**
     * Keep the illustrated interface on these two admin screens.
     */
    public function enqueue_admin_assets($hook_suffix)
    {
        $connections = $hook_suffix === 'settings_page_wprc-ai';
        if (!$connections && (!$this->settings_hook || $hook_suffix !== $this->settings_hook)) {
            return;
        }
        wp_enqueue_style(
            'wprc-admin',
            plugins_url('assets/admin.css', __FILE__),
            array(),
            WPRC_PLUGIN_VERSION . '-guide.2'
        );
        if (!$connections) {
            wp_enqueue_script('wprc-settings', plugins_url('assets/settings.js', __FILE__), [], WPRC_PLUGIN_VERSION, true);
        } else {
            wp_enqueue_script('wprc-setup', plugins_url('assets/guide/setup.js', __FILE__), [], WPRC_PLUGIN_VERSION . '-guide.2', true);
        }
    }

    public function add_settings_link($links)
    {
        $settings = '<a href="' . esc_url(admin_url('options-general.php?page=wp-remote-control')) . '">Settings</a>';
        $connect = '<a href="' . esc_url(admin_url('options-general.php?page=wprc-ai')) . '">AI connections</a>';
        $setup = '<a href="' . esc_url(admin_url('options-general.php?page=wprc-ai#setup')) . '">Guided setup</a>';
        array_unshift($links, $setup, $settings, $connect);
        return $links;
    }

    public function register_settings()
    {
        register_setting('wp_remote_control_settings', 'wp_remote_control_api_key', array(
            'sanitize_callback' => array($this, 'sanitize_api_key')
        ));
        register_setting('wp_remote_control_settings', 'wp_remote_control_write_enabled', array(
            'type' => 'boolean',
            'default' => false,
            'sanitize_callback' => array($this, 'sanitize_write_enabled')
        ));
        register_setting('wp_remote_control_settings', 'wp_remote_control_modules', array(
            'sanitize_callback' => array($this, 'sanitize_modules')
        ));
        register_setting('wp_remote_control_settings', 'wp_remote_control_write_modules', array(
            'sanitize_callback' => array($this, 'sanitize_write_modules')
        ));
    }

    public function sanitize_api_key($api_key)
    {
        // The key is compared byte for byte, so nothing may be cleaned out of
        // it: sanitize_text_field() silently dropped %xx sequences, <...> and
        // repeated spaces, and the saved hash then never matched the key the
        // dashboard sends. Reject such keys instead.
        $api_key = is_string($api_key) ? trim($api_key) : '';
        if ($api_key === '') {
            return get_option('wp_remote_control_api_key', '');
        }

        // update_option() sanitizes again through add_option() when the option
        // does not exist yet, so keep an already-hashed value unchanged.
        if (preg_match('/^sha256:[a-f0-9]{64}$/', $api_key)) {
            return $api_key;
        }

        // Printable ASCII without spaces: anything else cannot travel in a
        // Bearer header unchanged.
        if (!preg_match('/^[\x21-\x7E]+$/', $api_key)) {
            add_settings_error(
                'wp_remote_control_api_key',
                'api_key_invalid_characters',
                'The API key was not changed. Use only English letters, numbers and symbols, with no spaces.',
                'error'
            );
            return get_option('wp_remote_control_api_key', '');
        }

        if (strlen($api_key) < 32) {
            add_settings_error(
                'wp_remote_control_api_key',
                'api_key_too_short',
                'The API key was not changed. Use at least 32 characters.',
                'error'
            );
            return get_option('wp_remote_control_api_key', '');
        }

        add_settings_error(
            'wp_remote_control_api_key',
            'api_key_rotated',
            'API key updated. Store the value securely; WordPress now retains only its hash.',
            'updated'
        );

        return 'sha256:' . hash('sha256', $api_key);
    }

    /**
     * When WP_REMOTE_CONTROL_ENABLE_WRITES is set, the switch is disabled
     * and the form sends only its hidden "off" value. Keep the stored value
     * instead, so removing the constant later restores what was saved.
     */
    public function sanitize_write_enabled($value)
    {
        if (defined('WP_REMOTE_CONTROL_ENABLE_WRITES')) {
            return (bool) get_option('wp_remote_control_write_enabled', false);
        }
        return rest_sanitize_boolean($value);
    }

    public function run_migrations()
    {
        if (!current_user_can('manage_options')) {
            return;
        }

        if (get_option('wp_remote_control_schema_version', '') !== WPRC_PLUGIN_VERSION) {
            if (!WPRC_Core_API::install_schema()) {
                add_action('admin_notices', static function () {
                    if (!get_current_screen() || !in_array(get_current_screen()->id, ['settings_page_wp-remote-control','settings_page_wprc-ai'], true)) {
                        return;
                    }
                    echo '<div class="notice notice-error"><p>SuperSite MCP could not prepare its activity log. Check database permissions. Setup will retry on the next admin page.</p></div>';
                });
            }
        }

        // Migrate legacy plaintext option keys to a one-way hash. Constants
        // remain runtime secrets and are never rewritten.
        $stored_key = (string) get_option('wp_remote_control_api_key', '');
        if ($stored_key !== '' && strpos($stored_key, 'sha256:') !== 0) {
            update_option(
                'wp_remote_control_api_key',
                'sha256:' . hash('sha256', $stored_key),
                false
            );
            // A migration is not consent to an existing integration.
            WPRC_Key_Review::unbind();
        }
    }

    public function sanitize_modules($modules)
    {
        if (!is_array($modules)) {
            return array();
        }
        $available = WPRC_Module_Loader::get_available_modules();
        return array_filter($modules, function ($slug) use ($available) {
            return is_string($slug) && isset($available[$slug]);
        });
    }

    /**
     * Modules ticked "Allow changes". Only modules that can make changes
     * are kept.
     */
    public function sanitize_write_modules($modules)
    {
        if (!is_array($modules)) {
            return array();
        }
        $available = WPRC_Module_Loader::get_available_modules();
        return array_values(array_filter($modules, function ($slug) use ($available) {
            return is_string($slug) && isset($available[$slug]) && $available[$slug]['writes'];
        }));
    }

    public function handle_clear_logs()
    {
        if (!current_user_can('manage_options')) {
            wp_die('You are not allowed to clear the API log.', 403);
        }
        if (sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'] ?? '')) !== 'POST') {
            wp_die('Use the settings form.', '', ['response'=>405]);
        }
        check_admin_referer('wprc_clear_logs');

        global $wpdb;
        $deleted = $wpdb->query($wpdb->prepare('DELETE FROM %i', $this->core->get_log_table_name()));

        wp_safe_redirect(add_query_arg(
            array('page' => 'wp-remote-control', '_wprc_notice' => wp_create_nonce('wprc_notice'), 'wprc_logs_cleared' => $deleted === false ? 'failed' : (int) $deleted),
            admin_url('options-general.php')
        ));
        exit;
    }

    /**
     * Remove the stored API key, which switches the API off until a new key
     * is saved.
     */
    public function handle_remove_api_key()
    {
        if (!current_user_can('manage_options')) {
            wp_die('You are not allowed to remove the API key.', 403);
        }
        if (sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'] ?? '')) !== 'POST') {
            wp_die('Use the settings form.', '', ['response'=>405]);
        }
        check_admin_referer('wprc_remove_api_key');

        delete_option('wp_remote_control_api_key');

        wp_safe_redirect(add_query_arg(
            array('page' => 'wp-remote-control', '_wprc_notice' => wp_create_nonce('wprc_notice'), 'wprc_key_removed' => 1),
            admin_url('options-general.php')
        ));
        exit;
    }

    private static function has_api_key()
    {
        $api_key = defined('WP_REMOTE_CONTROL_API_KEY')
            ? (string) WP_REMOTE_CONTROL_API_KEY
            : (string) get_option('wp_remote_control_api_key', '');
        return $api_key !== '';
    }

    const MU_BRIDGE_SIGNATURE = 'WordPress Remote Control - MU Plugin Bridge';

    public static function mu_bridge_path()
    {
        return WPRC_Paths::legacy_bridge();
    }

    /**
     * Remove the MU bridge, but only a file this plugin wrote.
     */
    public static function remove_mu_bridge()
    {
        $path = self::mu_bridge_path();
        if (!is_file($path)) {
            return;
        }
        $head = (string) file_get_contents($path, false, null, 0, 512);
        if (strpos($head, self::MU_BRIDGE_SIGNATURE) !== false) {
            wp_delete_file($path);
        }
    }

    public function render_settings_page()
    {
        if (!current_user_can('manage_options')) {
            wp_die('Administrator access required.', '', ['response'=>403]);
        }
        $key_from_constant = defined('WP_REMOTE_CONTROL_API_KEY');
        $api_key = $key_from_constant
            ? (string) WP_REMOTE_CONTROL_API_KEY
            : (string) get_option('wp_remote_control_api_key', '');
        $has_api_key = $api_key !== '';
        $writes_from_constant = defined('WP_REMOTE_CONTROL_ENABLE_WRITES');
        $write_enabled = $writes_from_constant
            ? (bool) WP_REMOTE_CONTROL_ENABLE_WRITES
            : (bool) get_option('wp_remote_control_write_enabled', false);
        $enabled_modules = WPRC_Module_Loader::get_enabled_modules();
        $available_modules = WPRC_Module_Loader::get_available_modules();
        $mu_installed = file_exists(WPRC_Paths::legacy_bridge());
        $enabled_count = count(array_intersect(array_keys($available_modules), $enabled_modules));
        $write_modules = WPRC_Module_Loader::get_write_modules();

        global $wpdb;
        $log_stats = $wpdb->get_row($wpdb->prepare('SELECT COUNT(*) AS total, MIN(timestamp) AS oldest FROM %i', $this->core->get_log_table_name()));
        $log_error = (bool) $wpdb->last_error || !$log_stats;
        $logs_cleared = '';
        $key_removed = false;
        if (isset($_GET['_wprc_notice']) && wp_verify_nonce(sanitize_text_field(wp_unslash($_GET['_wprc_notice'])), 'wprc_notice')) {
            $logs_cleared = sanitize_key(wp_unslash($_GET['wprc_logs_cleared'] ?? ''));
            $key_removed = sanitize_text_field(wp_unslash($_GET['wprc_key_removed'] ?? '')) === '1' && !$has_api_key;
        }
        // The dashboard calls /wp-json/..., which needs pretty permalinks.
        $plain_permalinks = (string) get_option('permalink_structure', '') === '';

        // Group modules by tier: what a module can reach, not whether it is
        // on by default.
        $tiers = array(
            2 => array('label' => 'Everyday modules', 'icon' => 'dashicons-yes-alt', 'desc' => 'Content, comments, media and read-only site information.', 'modules' => array()),
            3 => array('label' => 'Site administration', 'icon' => 'dashicons-admin-tools', 'desc' => 'Can change who can sign in and what code runs: users, plugins, themes, updates and scheduled jobs. Allow changes only for the ones you use.', 'modules' => array()),
            4 => array('label' => 'High-risk modules', 'icon' => 'dashicons-warning', 'desc' => 'Read server files, create, download and restore full database backups, or run heavy scans. Switch on for a specific task, then off again.', 'modules' => array()),
        );

        foreach ($available_modules as $slug => $meta) {
            if (isset($tiers[$meta['tier']])) {
                $tiers[$meta['tier']]['modules'][$slug] = $meta;
            }
        }

        $status_items = array(
            array(
                'label' => 'Dashboard key',
                'value' => $has_api_key ? 'Configured' : 'Not set',
                'state' => $has_api_key ? 'is-ok' : 'is-off',
                'icon' => $has_api_key ? 'dashicons-yes-alt' : 'dashicons-minus',
            ),
            array(
                'label' => 'Remote changes',
                'value' => $write_enabled ? 'Allowed' : 'Read-only',
                'state' => $write_enabled ? 'is-warn' : 'is-ok',
                'icon' => $write_enabled ? 'dashicons-unlock' : 'dashicons-lock',
            ),
            array(
                'label' => 'Modules',
                'value' => sprintf('%d of %d on', $enabled_count, count($available_modules)),
                'state' => 'is-off',
                'icon' => 'dashicons-screenoptions',
            ),
            array(
                'label' => 'AI connections',
                'value' => get_option('wprc_ai_owner') ? 'Enabled' : 'Off',
                'state' => get_option('wprc_ai_owner') ? 'is-ok' : 'is-off',
                'icon' => 'dashicons-admin-links',
            ),
        );
        ?>
        <div class="wrap wprc-settings">
            <?php $wprc_section = 'settings'; require WPRC_PLUGIN_DIR . 'includes/admin-nav.php'; ?>
            <div class="wprc-hero">
                <div class="wprc-hero__brand">
                    <div>
                        <h1 class="wprc-hero__title">Module <span>settings</span></h1>
                        <p class="wprc-hero__sub">Choose what connected apps can read and change on this site.</p>
                        <a class="button button-primary" href="<?php echo esc_url(admin_url('options-general.php?page=wprc-ai#setup')); ?>">Connect Claude or Codex</a>
                    </div>
                    <img class="wprc-banner-art" alt="" src="<?php echo esc_url(plugins_url('assets/guide/modules.webp', __FILE__)); ?>">
                </div>
                <ul class="wprc-status">
                    <?php foreach ($status_items as $item): ?>
                    <li class="wprc-status__item <?php echo esc_attr($item['state']); ?>">
                        <span class="dashicons <?php echo esc_attr($item['icon']); ?>" aria-hidden="true"></span>
                        <span><strong><?php echo esc_html($item['label']); ?></strong><?php echo esc_html($item['value']); ?></span>
                    </li>
                    <?php endforeach; ?>
                </ul>
            </div>
            <hr class="wp-header-end">


            <?php if ($key_removed): ?>
            <div class="notice notice-success is-dismissible"><p>API key removed. Key-based access is off. Direct AI connections are managed separately.</p></div>
            <?php endif; ?>

            <?php if ($logs_cleared === 'failed'): ?>
            <div class="notice notice-error is-dismissible"><p>The API log could not be cleared.</p></div>
            <?php elseif ($logs_cleared !== ''): ?>
            <div class="notice notice-success is-dismissible"><p><?php echo esc_html(sprintf('API log cleared (%d entries removed).', (int) $logs_cleared)); ?></p></div>
            <?php endif; ?>

            <?php WPRC_Security_Events::render(); WPRC_Key_Review::render(); ?>
            <form method="post" action="options.php">
                <?php settings_fields('wp_remote_control_settings'); ?>

                <div class="wprc-grid">
                    <!-- API Key Section -->
                    <section class="wprc-card">
                        <div class="wprc-card__head">
                            <span class="wprc-card__icon dashicons dashicons-admin-network" aria-hidden="true"></span>
                            <div>
                                <h2>API key</h2>
                                <p>Leave blank for Claude or Codex. Saving a new key gives its holder read access to enabled modules, including private data. You review each change.</p>
                            </div>
                        </div>
                        <label class="wprc-label" for="wprc-api-key"><?php echo $has_api_key ? 'Replace key' : 'New key'; ?></label>
                        <div class="wprc-key-row">
                            <input type="password" id="wprc-api-key" name="wp_remote_control_api_key" value="" minlength="32" autocomplete="new-password" class="wprc-input"
                                   placeholder="<?php echo esc_attr($has_api_key ? 'Leave blank to keep the current key' : 'At least 32 characters'); ?>"
                                   <?php disabled($key_from_constant); ?> />
                            <?php if (!$key_from_constant): ?>
                            <button type="button" class="button" id="wprc-generate-key" hidden>Generate key</button>
                            <?php endif; ?>
                        </div>
                        <p id="wprc-key-generated" class="wprc-key-generated" role="status" hidden>
                            New key generated. Copy it into the dashboard now, then save. WordPress keeps only its hash, so it cannot be shown again.
                        </p>
                        <p class="wprc-help">
                            <?php echo $has_api_key ? 'A key is configured. Leave blank to keep it, or enter at least 32 characters to rotate it.' : 'Enter a new key of at least 32 characters.'; ?>
                            Use English letters, numbers and symbols, with no spaces. WordPress stores only a one-way hash.
                        </p>
                        <?php if ($key_from_constant): ?>
                        <p class="wprc-note">The key is set by the <code>WP_REMOTE_CONTROL_API_KEY</code> constant in wp-config.php, so it cannot be changed or removed here. The constant can hold the key's hash (<code>sha256:</code> followed by 64 hex characters) instead of the key itself.</p>
                        <?php elseif ($has_api_key): ?>
                        <p class="wprc-actions wprc-key-remove">
                            <button type="submit" form="wprc-remove-key-form" class="button wprc-button-danger">Remove key</button>
                            <span class="wprc-help">Switches off key-based access only.</span>
                        </p>
                        <?php endif; ?>
                        <?php if ($has_api_key): ?>
                        <div class="wprc-endpoint">
                            <span class="wprc-label">Site address for the dashboard</span>
                            <div class="wprc-endpoint__row">
                                <code id="wprc-site-address"><?php echo esc_html(untrailingslashit(home_url())); ?></code>
                                <button type="button" class="button button-small" id="wprc-copy-site-address" hidden>Copy</button>
                            </div>
                            <p class="wprc-help">Paste this into the dashboard's Add site form, with the key above.</p>
                        </div>
                        <?php endif; ?>
                        <?php if ($plain_permalinks): ?>
                        <p class="wprc-note">Direct connections require pretty permalinks. Choose any other setting under <a href="<?php echo esc_url(admin_url('options-permalink.php')); ?>">Settings &gt; Permalinks</a>.</p>
                        <?php endif; ?>
                    </section>

                    <!-- Remote changes -->
                    <section class="wprc-card" id="wprc-permissions">
                        <div class="wprc-card__head">
                            <span class="wprc-card__icon dashicons <?php echo $write_enabled ? 'dashicons-unlock' : 'dashicons-lock'; ?>" aria-hidden="true"></span>
                            <div>
                                <h2>Remote changes</h2>
                                <p>Read-only access is enough for monitoring.</p>
                            </div>
                        </div>
                        <label class="wprc-toggle" for="wprc-writes">
                            <input type="hidden" name="wp_remote_control_write_enabled" value="0" />
                            <input type="checkbox" id="wprc-writes" class="wprc-toggle__input" name="wp_remote_control_write_enabled" value="1" <?php checked($write_enabled); ?> <?php disabled($writes_from_constant); ?> />
                            <span class="wprc-toggle__track" aria-hidden="true"></span>
                            <span class="wprc-toggle__text">
                                <strong>Allow remote changes</strong>
                                <span>You approve each change requested through a direct AI connection.</span>
                            </span>
                        </label>
                        <p class="wprc-help">Leave this off for read-only access. To allow edits, turn it on and tick <strong>Allow changes</strong> for the modules you need. Save and reconnect your app to grant new permissions. You must approve each change and backup download requested by API key.</p>
                        <?php if ($writes_from_constant): ?>
                        <p class="wprc-note">Set by the <code>WP_REMOTE_CONTROL_ENABLE_WRITES</code> constant in wp-config.php, so it cannot be changed here.</p>
                        <?php endif; ?>
                    </section>
                </div>

                <!-- Core Module (always on) -->
                <section class="wprc-card wprc-card--muted">
                    <div class="wprc-card__head">
                        <span class="wprc-card__icon dashicons dashicons-shield" aria-hidden="true"></span>
                        <div>
                            <h2>Core</h2>
                            <p>Always on. These protect and describe the API.</p>
                        </div>
                    </div>
                    <ul class="wprc-chips">
                        <li>Health check</li>
                        <li>Rate limiting</li>
                        <li>API authentication</li>
                        <li>Capabilities manifest</li>
                    </ul>
                </section>

                <!-- Module Tiers -->
                <?php foreach ($tiers as $tier_num => $tier): ?>
                <?php
                    if (empty($tier['modules'])) {
                        continue;
                    }
                    $tier_on = count(array_intersect(array_keys($tier['modules']), $enabled_modules));
                ?>
                <section class="wprc-card wprc-tier wprc-tier--<?php echo (int) $tier_num; ?>">
                    <div class="wprc-card__head">
                        <span class="wprc-card__icon dashicons <?php echo esc_attr($tier['icon']); ?>" aria-hidden="true"></span>
                        <div>
                            <h2><?php echo esc_html($tier['label']); ?></h2>
                            <p><?php echo esc_html($tier['desc']); ?></p>
                        </div>
                        <span class="wprc-pill"><?php echo esc_html(sprintf('%d of %d on', $tier_on, count($tier['modules']))); ?></span>
                    </div>
                    <div class="wprc-modules">
                        <?php foreach ($tier['modules'] as $slug => $meta): ?>
                        <div class="wprc-module" data-module="<?php echo esc_attr($slug); ?>">
                            <label class="wprc-module__switch" for="mod_<?php echo esc_attr($slug); ?>">
                                <input type="checkbox"
                                       class="wprc-toggle__input"
                                       name="wp_remote_control_modules[]"
                                       value="<?php echo esc_attr($slug); ?>"
                                       id="mod_<?php echo esc_attr($slug); ?>"
                                       <?php checked(in_array($slug, $enabled_modules)); ?> />
                                <span class="wprc-toggle__track" aria-hidden="true"></span>
                                <span class="wprc-module__text">
                                    <strong><?php echo esc_html($meta['label']); ?></strong>
                                    <span><?php echo esc_html($meta['description']); ?></span>
                                </span>
                            </label>
                            <div class="wprc-module__writes">
                                <?php if ($meta['writes']): ?>
                                <label for="write_<?php echo esc_attr($slug); ?>">
                                    <input type="checkbox"
                                           name="wp_remote_control_write_modules[]"
                                           value="<?php echo esc_attr($slug); ?>"
                                           id="write_<?php echo esc_attr($slug); ?>"
                                           <?php checked(in_array($slug, $write_modules, true)); ?> />
                                    Allow changes
                                </label>
                                <?php else: ?>
                                <span>Read-only</span>
                                <?php endif; ?>
                            </div>
                        </div>
                        <?php endforeach; ?>
                    </div>
                </section>
                <?php endforeach; ?>

                <div class="wprc-savebar">
                    <?php submit_button('Save Settings', 'primary', 'submit', false); ?>
                </div>
            </form>

            <?php if ($has_api_key && !$key_from_constant): ?>
            <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" id="wprc-remove-key-form" hidden>
                <input type="hidden" name="action" value="wprc_remove_api_key" />
                <?php wp_nonce_field('wprc_remove_api_key'); ?>
            </form>
            <?php endif; ?>

            <?php if ($mu_installed): ?>
                <p class="wprc-caution">A legacy emergency access file is present. This release no longer loads the API through that file. Deactivating this plugin removes its old bridge and disconnects apps.</p>
            <?php endif; ?>

            <p class="wprc-help">Update checks contact WordPress.org and configured update providers. Core file checks send your WordPress version and language to WordPress.org. Security checks can request your uploads URL. See readme.txt for details.</p>
            <!-- API log -->
            <section class="wprc-card">
                <div class="wprc-card__head">
                    <span class="wprc-card__icon dashicons dashicons-list-view" aria-hidden="true"></span>
                    <div>
                        <h2>API activity log</h2>
                        <p>The API log records the request time, IP address, route, method, duration and status. New entries omit request bodies. Entries older than 90 days are removed automatically. The log can only be cleared here, so a leaked API key cannot erase its own trail.</p>
                    </div>
                </div>
                <p class="wprc-state is-off">
                    <span class="dashicons dashicons-database" aria-hidden="true"></span>
                    <?php
                    $log_total = $log_stats ? (int) $log_stats->total : 0;
                    if ($log_error) {
                        echo 'Log summary unavailable. Check database access.';
                    } else {
                        echo esc_html($log_total === 0
                            ? 'The log is empty.'
                            : sprintf('%d entries since %s UTC', $log_total, $log_stats->oldest));
                    }
                    ?>
                </p>
                <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" class="wprc-actions" id="wprc-clear-logs-form">
                    <input type="hidden" name="action" value="wprc_clear_logs" />
                    <?php wp_nonce_field('wprc_clear_logs'); ?>
                    <button type="submit" class="button button-secondary" <?php disabled($log_total === 0); ?>>Clear API log and security history</button>
                </form>
            </section>
        </div>

        <?php
    }
}

// Initialize the plugin
new WPRC_Directory_Admin();
