<?php
if (!defined('ABSPATH')) { exit; }

class WPRC_Module_Updates
{
    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/updates', array(
            'methods'  => 'GET,POST',
            'callback' => array($this, 'handle'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/manage-updates',
            'endpoint' => WPRC_Core_API::endpoint('updates'),
            'label' => 'Updates Management',
            'description' => 'Check and apply WordPress, plugin, and theme updates',
            'methods' => array('GET', 'POST'),
            'auth_required' => true,
            'auth_type' => 'bearer'
        ));
    }

    public function handle($request)
    {
        $method = $request->get_method();

        switch ($method) {
            case 'GET':
                $response = $this->get_available_updates($request);
                break;
            case 'POST':
                $response = $this->run_updates($request);
                break;
            default:
                $response = new WP_REST_Response(array('error' => 'Method not allowed'), 405);
        }

        return $response;
    }

    // last_checked is the time of an attempt, including failed requests.
    // Never describe a transient as a confirmed live check.
    private function metadata_status($type, $data)
    {
        if (!is_object($data) || empty($data->last_checked)
            || ($type === 'core'
                ? (empty($data->updates) || !is_array($data->updates))
                : (!is_array($data->response ?? null) || !is_array($data->checked ?? null)))) {
            return 'unavailable';
        }
        $age = time() - (int) $data->last_checked;
        return $age < 0 || $age >= 12 * HOUR_IN_SECONDS ? 'stale' : 'cached';
    }

    private function get_available_updates($request)
    {
        $type = $request->get_param('type');
        if ($type !== null && !in_array($type, array('plugins', 'themes', 'core'), true)) {
            return new WP_REST_Response(array('error' => 'Invalid update type'), 400);
        }
        // WordPress reuses its last answer from WordPress.org for up to 12
        // hours. force=true asks again now, like wp-admin's "Check again".
        // Only the last-checked time is reset, so the previous results stay
        // if WordPress.org cannot be reached.
        $force = rest_sanitize_boolean($request->get_param('force'));
        if ($force) {
            foreach (array('update_plugins', 'update_themes') as $transient) {
                $current = get_site_transient($transient);
                if (is_object($current)) {
                    $current->last_checked = 0;
                    set_site_transient($transient, $current);
                }
            }
        }
        wp_update_plugins();
        wp_update_themes();
        wp_version_check(array(), $force);

        $result = array('success' => true);
        $metadata = array();

        // Plugin updates
        if (!$type || $type === 'plugins') {
            $plugin_updates = get_site_transient('update_plugins');
            $metadata['plugins'] = $plugin_updates;
            $result['plugins'] = array(
                'available' => array(),
                'total' => 0
            );

            if ($this->metadata_status('plugins', $plugin_updates) === 'cached') {
                foreach ($plugin_updates->response as $plugin_file => $plugin_data) {
                    $result['plugins']['available'][] = array(
                        'plugin' => $plugin_file,
                        'slug' => $plugin_data->slug ?? '',
                        'current_version' => $plugin_updates->checked[$plugin_file] ?? 'unknown',
                        'new_version' => $plugin_data->new_version ?? '',
                        'package' => !empty($plugin_data->package)
                    );
                }
                $result['plugins']['total'] = count($plugin_updates->response);
            }
        }

        // Theme updates
        if (!$type || $type === 'themes') {
            $theme_updates = get_site_transient('update_themes');
            $metadata['themes'] = $theme_updates;
            $result['themes'] = array(
                'available' => array(),
                'total' => 0
            );

            if ($this->metadata_status('themes', $theme_updates) === 'cached') {
                foreach ($theme_updates->response as $theme_slug => $theme_data) {
                    $result['themes']['available'][] = array(
                        'theme' => $theme_slug,
                        'current_version' => $theme_updates->checked[$theme_slug] ?? 'unknown',
                        'new_version' => $theme_data['new_version'] ?? '',
                        'package' => !empty($theme_data['package'])
                    );
                }
                $result['themes']['total'] = count($theme_updates->response);
            }
        }

        // Core updates
        if (!$type || $type === 'core') {
            $core_updates = get_site_transient('update_core');
            $metadata['core'] = $core_updates;
            $current_version = get_bloginfo('version');
            $result['core'] = array(
                'current_version' => $current_version,
                'available' => array(),
                'update_available' => false
            );

            if ($this->metadata_status('core', $core_updates) === 'cached') {
                foreach ($core_updates->updates as $update) {
                    if ($update->response === 'upgrade') {
                        $result['core']['available'][] = array(
                            'version' => $update->version,
                            'locale' => $update->locale ?? 'en_US',
                            'package' => !empty($update->download)
                        );
                        $result['core']['update_available'] = true;
                    }
                }
            }
        }

        foreach ($metadata as $kind => $data) {
            $status = $this->metadata_status($kind, $data);
            $result[$kind]['status'] = $status;
            $result[$kind]['last_checked'] = (int) ($data->last_checked ?? 0) ?: null;
            if ($status !== 'cached') {
                $result[$kind]['available'] = array();
                $result[$kind][$kind === 'core' ? 'update_available' : 'total'] = null;
            }
        }
        return new WP_REST_Response($result, 200);
    }

    private function run_updates($request)
    {
        $type = $request->get_param('type'); // 'plugins', 'themes', 'core'
        $items = $request->get_param('items'); // Specific items to update (array or 'all')

        if (!in_array($type, array('plugins', 'themes', 'core'), true)) {
            return new WP_REST_Response(array('error' => 'Type parameter required (plugins, themes, or core)'), 400);
        }
        // Updating everything must be asked for explicitly with items=all;
        // a dropped or empty items field must not upgrade every package.
        if (($type === 'plugins' || $type === 'themes') && empty($items)) {
            return new WP_REST_Response(array(
                'error' => 'The items parameter is required: a plugin file or theme slug, a list of them, or "all"'
            ), 400);
        }

        if (!wp_is_file_mod_allowed('automatic_updater') || !wp_is_file_mod_allowed('update_' . $type)) {
            return new WP_REST_Response(array('error' => 'Host policy prevents updates'), 403);
        }
        if ($type !== 'core') {
            foreach ((array) $items as $item) {
                if (!is_string($item) || $item === '') {
                    return new WP_REST_Response(array('error' => 'Invalid update item'), 400);
                }
            }
        }

        // The upgrader requests filesystem credentials even on non-admin requests.
        if (!function_exists('request_filesystem_credentials')) {
            require_once ABSPATH . 'wp-admin/includes/file.php';
        }
        if (!class_exists('Automatic_Upgrader_Skin')) {
            require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
        }

        // Use silent skin for API
        $skin = new Automatic_Upgrader_Skin();

        $results = array(
            'success' => true,
            'type' => $type,
            'updated' => array(),
            'failed' => array(),
            'skipped' => array()
        );

        switch ($type) {
            case 'plugins':
                $results = $this->update_plugins($items, $skin, $results);
                break;
            case 'themes':
                $results = $this->update_themes($items, $skin, $results);
                break;
            case 'core':
                $results = $this->update_core($skin, $results);
                break;
            default:
                return new WP_REST_Response(array('error' => 'Invalid type. Use: plugins, themes, or core'), 400);
        }

        // A failed update must not look like a success to a client that only
        // checks the HTTP status. The body still lists what did update.
        if (!empty($results['failed'])) {
            $results['success'] = false;
            $results['error'] = $results['failed'][0]['error'];
            return new WP_REST_Response($results, 500);
        }

        return new WP_REST_Response($results, 200);
    }

    /**
     * The reason an upgrade failed: its WP_Error, or else the last message
     * the upgrader reported.
     */
    private function failure_message($result, $skin)
    {
        if (is_wp_error($result)) {
            return $result->get_error_message();
        }
        $messages = method_exists($skin, 'get_upgrade_messages') ? (array) $skin->get_upgrade_messages() : array();
        $last = trim(wp_strip_all_tags((string) end($messages)));
        return $last !== '' ? $last : 'Update failed';
    }

    // Check the actual package WordPress is about to fetch, including after
    // any update metadata refresh by the upgrader.
    private function with_download_guard($type, $updates, $callback)
    {
        $guard = static function ($reply, $package, $upgrader, $extra) use ($type, $updates) {
            $item = $extra[$type] ?? '';
            $offer = (array) ($updates->response[$item] ?? array());
            $slug = $type === 'plugin' ? ($offer['slug'] ?? '') : $item;
            $version = $offer['new_version'] ?? '';
            $installed = $type === 'plugin'
                ? (get_plugins()[$item]['Version'] ?? '')
                : wp_get_theme($item)->get('Version');
            if ($reply !== false || !is_string($slug) || !is_string($version)
                || !$installed || ($updates->checked[$item] ?? null) !== $installed
                || !version_compare($version, $installed, '>')
                || !preg_match('/^[a-zA-Z0-9_-]+$/D', $slug)
                || !preg_match('/^[a-zA-Z0-9._-]+$/D', $version)
                || ($type === 'plugin' && dirname($item) !== '.' && dirname($item) !== $slug)
                || $package !== ($offer['package'] ?? '')
                || $package !== "https://downloads.wordpress.org/{$type}/{$slug}.{$version}.zip") {
                return new WP_Error('wprc_package', 'A matching WordPress.org update package is required.');
            }
            return false;
        };
        add_filter('upgrader_pre_download', $guard, PHP_INT_MAX, 4);
        try {
            return $callback();
        } finally {
            remove_filter('upgrader_pre_download', $guard, PHP_INT_MAX);
        }
    }

    private function update_plugins($items, $skin, $results)
    {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        wp_update_plugins();
        $plugin_updates = get_site_transient('update_plugins');

        if ($this->metadata_status('plugins', $plugin_updates) !== 'cached') {
            $results['failed'][] = array('error' => 'Update metadata is unavailable or stale.');
            return $results;
        }

        if (empty($plugin_updates->response)) {
            $results['message'] = 'No plugin updates available';
            return $results;
        }

        $plugins_to_update = array();

        if ($items === 'all') {
            $plugins_to_update = array_keys($plugin_updates->response);
        } else {
            $items_array = is_array($items) ? $items : array($items);
            foreach ($items_array as $plugin) {
                if (isset($plugin_updates->response[$plugin])) {
                    $plugins_to_update[] = $plugin;
                } else {
                    $results['skipped'][] = array(
                        'plugin' => $plugin,
                        'reason' => 'No update available or plugin not found'
                    );
                }
            }
        }

        if (empty($plugins_to_update)) {
            $results['message'] = 'No plugins to update';
            return $results;
        }

        // Plugin_Upgrader::upgrade() deactivates an active plugin before
        // replacing it and leaves switching it back on to the wp-admin
        // screen, so over the API the plugin stayed off. The bulk upgrader
        // keeps plugins active, as WordPress's own one-click update does.
        $upgrader = new Plugin_Upgrader($skin);
        $active = array();
        foreach ($plugins_to_update as $plugin) {
            $active[$plugin] = is_plugin_active($plugin);
        }
        $upgraded = $this->with_download_guard('plugin', $plugin_updates, static function () use ($upgrader, $plugins_to_update) {
            return $upgrader->bulk_upgrade($plugins_to_update);
        });
        wp_clean_plugins_cache(false);
        $installed = get_plugins();

        foreach ($plugins_to_update as $plugin) {
            $result = is_array($upgraded) && array_key_exists($plugin, $upgraded) ? $upgraded[$plugin] : null;

            if (is_array($result) && isset($installed[$plugin]['Version'])
                && $installed[$plugin]['Version'] === ($plugin_updates->response[$plugin]->new_version ?? null)
                && is_plugin_active($plugin) === $active[$plugin]) {
                $results['updated'][] = array(
                    'plugin' => $plugin,
                    'new_version' => $plugin_updates->response[$plugin]->new_version ?? 'unknown'
                );
            } elseif ($result === true) {
                $results['skipped'][] = array(
                    'plugin' => $plugin,
                    'reason' => 'Already up to date'
                );
            } else {
                $results['failed'][] = array(
                    'plugin' => $plugin,
                    'error' => $upgraded === false
                        ? 'WordPress could not get write access to the plugin files.'
                        : (is_array($result) ? 'Installed plugin version or activation state was not confirmed.' : $this->failure_message($result, $skin))
                );
            }
        }

        $results['message'] = count($results['updated']) . ' plugin(s) updated, ' . count($results['failed']) . ' failed';
        $results['success'] = empty($results['failed']);
        return $results;
    }

    private function update_themes($items, $skin, $results)
    {
        wp_update_themes();
        $theme_updates = get_site_transient('update_themes');

        if ($this->metadata_status('themes', $theme_updates) !== 'cached') {
            $results['failed'][] = array('error' => 'Update metadata is unavailable or stale.');
            return $results;
        }

        if (empty($theme_updates->response)) {
            $results['message'] = 'No theme updates available';
            return $results;
        }

        $themes_to_update = array();

        if ($items === 'all') {
            $themes_to_update = array_keys($theme_updates->response);
        } else {
            $items_array = is_array($items) ? $items : array($items);
            foreach ($items_array as $theme) {
                if (isset($theme_updates->response[$theme])) {
                    $themes_to_update[] = $theme;
                } else {
                    $results['skipped'][] = array(
                        'theme' => $theme,
                        'reason' => 'No update available or theme not found'
                    );
                }
            }
        }

        if (empty($themes_to_update)) {
            $results['message'] = 'No themes to update';
            return $results;
        }

        $upgrader = new Theme_Upgrader($skin);

        foreach ($themes_to_update as $theme) {
            $result = $this->with_download_guard('theme', $theme_updates, static function () use ($upgrader, $theme) {
                return $upgrader->upgrade($theme);
            });
            wp_clean_themes_cache(false);

            if ($result === true && wp_get_theme($theme)->get('Version') === ($theme_updates->response[$theme]['new_version'] ?? null)) {
                $results['updated'][] = array(
                    'theme' => $theme,
                    'new_version' => $theme_updates->response[$theme]['new_version'] ?? 'unknown'
                );
            } else {
                $results['failed'][] = array(
                    'theme' => $theme,
                    'error' => $result === true ? 'Installed theme version was not confirmed.' : $this->failure_message($result, $skin)
                );
            }
        }

        $results['message'] = count($results['updated']) . ' theme(s) updated, ' . count($results['failed']) . ' failed';
        $results['success'] = empty($results['failed']);
        return $results;
    }

    private function update_core($skin, $results)
    {
        wp_version_check();
        $core_updates = get_site_transient('update_core');

        if ($this->metadata_status('core', $core_updates) !== 'cached') {
            $results['failed'][] = array('error' => 'Update metadata is unavailable or stale.');
            return $results;
        }

        // Only a core upgrade needs the admin API. Core_Upgrader::check_files()
        // also needs get_core_checksums() from this file on REST requests.
        if (!function_exists('get_core_updates')) {
            require_once ABSPATH . 'wp-admin/includes/update.php';
        }
        $offers = get_core_updates(array('dismissed' => true));
        if (!is_array($offers)) {
            $results['failed'][] = array('error' => 'Core update metadata is unavailable.');
            return $results;
        }
        $update = null;
        foreach ($offers as $u) {
            if ($u->response === 'upgrade') {
                $update = $u;
                break;
            }
        }

        if (!$update) {
            $results['message'] = 'WordPress is already up to date';
            $results['current_version'] = get_bloginfo('version');
            return $results;
        }

        $upgrader = new Core_Upgrader($skin);
        $result = $upgrader->upgrade($update);

        if ($result === true || (is_string($result) && $result === $update->version)) {
            $results['updated'][] = array(
                'from_version' => get_bloginfo('version'),
                'to_version' => $update->version
            );
            $results['message'] = 'WordPress updated to version ' . $update->version;
        } else {
            $results['failed'][] = array(
                'error' => is_wp_error($result) ? $result->get_error_message() : 'Core upgrader did not confirm success'
            );
            $results['success'] = false;
            $results['message'] = is_wp_error($result)
                ? 'Core update failed: ' . $result->get_error_message()
                : 'Core update was not confirmed';
        }

        return $results;
    }
}
