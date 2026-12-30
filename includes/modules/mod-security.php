<?php
if (!defined('ABSPATH')) { exit; }

class WPRC_Module_Security
{
    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/security', array(
            'methods'  => 'GET',
            'callback' => array($this, 'security_scan'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/security',
            'endpoint' => WPRC_Core_API::endpoint('security'),
            'label' => 'Security Checks',
            'description' => 'Read-only security posture checks and recommendations',
            'methods' => array('GET'),
            'auth_required' => true,
            'auth_type' => 'bearer'
        ));
    }

    public function security_scan($request)
    {
        $issues = array();
        $recommendations = array();

        // 1. Check debug mode
        if (defined('WP_DEBUG') && WP_DEBUG) {
            $issues[] = array(
                'severity' => 'warning',
                'issue' => 'Debug mode is enabled',
                'detail' => 'WP_DEBUG is set to true'
            );
        }

        // 2. File permissions. Being writable by the group or by everyone is
        // the risk; being stricter than 0644 (for example 0600) is not.
        $sensitive_files = array(
            'wp-config.php' => $this->wp_config_path(),
            '.htaccess' => path_join(WPRC_Paths::core(), '.htaccess'),
        );
        foreach ($sensitive_files as $name => $file) {
            if ($file === '' || !@file_exists($file)) {
                continue;
            }
            $mode = fileperms($file) & 0777;
            if ($mode & 0022) {
                $issues[] = array(
                    'severity' => 'high',
                    'issue' => 'Insecure file permissions',
                    'detail' => sprintf('%s has permissions %04o, so other accounts on the server can change it (0644 or stricter is safer)', $name, $mode)
                );
            } elseif ($name === 'wp-config.php' && ($mode & 0004)) {
                $recommendations[] = sprintf('wp-config.php can be read by every account on the server (permissions %04o). Use 0640 or 0600 if the host allows it.', $mode);
            }
        }

        // 3. Directory listing: ask the uploads folder, which has no index
        // file of its own, whether it lists its files. This works the same
        // on Apache, Nginx and LiteSpeed.
        $listing = $this->directory_listing_enabled();
        if ($listing === true) {
            $issues[] = array(
                'severity' => 'medium',
                'issue' => 'Directory listing is enabled',
                'detail' => 'The uploads folder shows a list of its files to anyone who opens it'
            );
        } elseif ($listing === null) {
            $recommendations[] = 'The uploads directory check did not return a verified HTTPS page.';
        }

        // 4. HTTPS: judge the site address, not this request, which may reach
        // WordPress over plain HTTP behind a proxy or CDN.
        $uses_https = function_exists('wp_is_using_https')
            ? wp_is_using_https()
            : (strpos(home_url(), 'https://') === 0 && strpos(site_url(), 'https://') === 0);
        if (!$uses_https) {
            $issues[] = array(
                'severity' => 'high',
                'issue' => 'Site not using HTTPS',
                'detail' => 'The site address or WordPress address in Settings > General starts with http://'
            );
        }

        // 5. Check admin username
        $admin_user = get_user_by('login', 'admin');
        if ($admin_user) {
            $issues[] = array(
                'severity' => 'medium',
                'issue' => 'Default admin username in use',
                'detail' => 'Username "admin" exists and is commonly targeted'
            );
        }

        // 6. Check WordPress version
        global $wp_version;
        $update_data = get_site_transient('update_core');
        if ($update_data && !empty($update_data->updates) && $update_data->updates[0]->response == 'upgrade') {
            $issues[] = array(
                'severity' => 'high',
                'issue' => 'WordPress core update available',
                'detail' => 'Current: ' . $wp_version . ', Available: ' . $update_data->updates[0]->current
            );
        }

        // 7. Check for inactive plugins
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $inactive_count = 0;
        foreach (array_keys(get_plugins()) as $plugin_file) {
            if (!is_plugin_active($plugin_file)) {
                $inactive_count++;
            }
        }

        if ($inactive_count > 0) {
            $recommendations[] = 'Remove ' . $inactive_count . ' inactive plugin(s) to reduce attack surface';
        }

        // 8. Check for file editor
        if (!defined('DISALLOW_FILE_EDIT') || !DISALLOW_FILE_EDIT) {
            $issues[] = array(
                'severity' => 'medium',
                'issue' => 'File editor is enabled',
                'detail' => 'DISALLOW_FILE_EDIT is not set to true'
            );
        }

        // 9. Check database prefix
        global $wpdb;
        if ($wpdb->prefix === 'wp_') {
            $issues[] = array(
                'severity' => 'low',
                'issue' => 'Default database prefix in use',
                'detail' => 'Using wp_ prefix is a common target for SQL injection'
            );
        }

        // 10. Check for XML-RPC
        if (has_filter('xmlrpc_enabled') === false) {
            $recommendations[] = 'Consider disabling XML-RPC if not needed (potential brute-force vector)';
        }

        // Calculate security score
        $high_issues = count(array_filter($issues, function ($i) { return $i['severity'] === 'high'; }));
        $medium_issues = count(array_filter($issues, function ($i) { return $i['severity'] === 'medium'; }));
        $low_issues = count(array_filter($issues, function ($i) { return $i['severity'] === 'low'; }));

        $score = 100 - ($high_issues * 20) - ($medium_issues * 10) - ($low_issues * 5);
        $score = max(0, $score);

        if ($score >= 80)
            $grade = 'A';
        elseif ($score >= 60)
            $grade = 'B';
        elseif ($score >= 40)
            $grade = 'C';
        elseif ($score >= 20)
            $grade = 'D';
        else
            $grade = 'F';

        return new WP_REST_Response(array(
            'success' => true,
            'security_score' => $score,
            'grade' => $grade,
            'issues' => $issues,
            'recommendations' => $recommendations,
            'summary' => array(
                'high' => $high_issues,
                'medium' => $medium_issues,
                'low' => $low_issues,
                'warnings' => count(array_filter($issues, function ($i) { return $i['severity'] === 'warning'; }))
            ),
            'scanned_at' => current_time('mysql')
        ), 200);
    }

    /**
     * wp-config.php may sit in the WordPress folder or the one above it.
     */
    private function wp_config_path()
    {
        $core = WPRC_Paths::core();
        $config = path_join($core, 'wp-config.php');
        if (@file_exists($config)) {
            return $config;
        }
        $parent = dirname($core);
        if (@file_exists($parent . '/wp-config.php') && !@file_exists($parent . '/wp-settings.php')) {
            return $parent . '/wp-config.php';
        }
        return '';
    }

    /**
     * true when the uploads folder lists its files, false when it does not,
     * null when the site cannot reach itself to check.
     */
    private function directory_listing_enabled()
    {
        $uploads = wp_upload_dir(null, false);
        if (empty($uploads['baseurl']) || wp_parse_url($uploads['baseurl'], PHP_URL_SCHEME) !== 'https') {
            return null;
        }
        $response = wp_safe_remote_get(trailingslashit($uploads['baseurl']), array(
            'timeout' => 5,
            'redirection' => 0,
            'sslverify' => true,
            'limit_response_size' => 65536,
        ));
        if (is_wp_error($response) || wp_remote_retrieve_response_code($response) !== 200) {
            return null;
        }
        $body = (string) wp_remote_retrieve_body($response);
        return (bool) preg_match('#<title>\s*Index of\s*/#i', $body);
    }
}
