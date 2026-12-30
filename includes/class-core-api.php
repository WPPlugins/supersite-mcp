<?php
/**
 * SuperSite MCP - Core API
 * 
 * Contains always-on functionality: authentication, rate limiting,
 * health check, capabilities manifest, and logging infrastructure.
 *
 * @package SuperSite MCP
 */

if (!defined('ABSPATH')) {
    exit;
}

class WPRC_Core_API
{
    private static $initialized = false;
    private $api_key;
    private $api_key_is_hash = false;
    private $plugin_version = WPRC_PLUGIN_VERSION;
    private $log_table_name;

    // Rate limiting configuration
    private $rate_limit_requests = 60;
    private $rate_limit_window = 60;
    private $rate_limit_lockout = 300;

    // Registered modules
    private $modules = array();

    // Requests already counted against the rate limit. WordPress re-runs the
    // permission callback once per route method when it builds the Allow
    // header after dispatch; those re-checks must not count again.
    private $rate_counted_requests;

    public function __construct()
    {
        global $wpdb;
        $this->rate_counted_requests = new SplObjectStorage();
        $this->log_table_name = $wpdb->prefix . 'remote_control_logs';

        // Older must-use bridges can load this class before the active plugin.
        if (is_multisite() || !defined('WPRC_PLUGIN_DIR')) {
            return;
        }
        $configured_key = defined('WP_REMOTE_CONTROL_API_KEY')
            ? (string) WP_REMOTE_CONTROL_API_KEY
            : (string) get_option('wp_remote_control_api_key', '');

        $this->api_key_is_hash = strpos($configured_key, 'sha256:') === 0;
        $this->api_key = $this->api_key_is_hash
            ? substr($configured_key, 7)
            : $configured_key;

        if (empty($this->api_key)) {
            return;
        }
        if (self::$initialized) {
            return;
        }
        self::$initialized = true;

        add_action('rest_api_init', array($this, 'register_core_routes'));
        add_filter('rest_dispatch_request', [$this, 'review_key_request'], 10, 4);
        add_filter('rest_post_dispatch', array($this, 'audit_rest_response'), 10, 3);
        add_filter('rest_post_dispatch', array($this, 'send_no_cache_headers'), 10, 3);

        // The WordPress 6.9 Abilities API integration was removed in 2.3.2:
        // WordPress rejected every ability (no execute_callback), so none
        // were ever registered and each attempt logged a notice.
    }

    /**
     * Install or upgrade the audit-log table.
     *
     * This is called on plugin activation and from an explicit versioned
     * admin migration, never during WordPress setup mode.
     */
    public static function install_schema()
    {
        if (defined('WP_SETUP_CONFIG') && WP_SETUP_CONFIG) {
            return;
        }

        global $wpdb;
        $table_name = $wpdb->prefix . 'remote_control_logs';
        $charset_collate = $wpdb->get_charset_collate();

        $sql = "CREATE TABLE $table_name (
            id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
            timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            action VARCHAR(100) NOT NULL,
            endpoint VARCHAR(255) NOT NULL,
            method VARCHAR(10) NOT NULL,
            ip_address VARCHAR(45) NOT NULL,
            user_agent TEXT,
            request_params LONGTEXT,
            response_code INT(3),
            response_message TEXT,
            execution_time FLOAT,
            PRIMARY KEY (id),
            KEY idx_timestamp (timestamp),
            KEY idx_action (action),
            KEY idx_endpoint (endpoint)
        ) $charset_collate;";

        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        dbDelta($sql);
        $columns = $wpdb->get_col($wpdb->prepare('SHOW COLUMNS FROM %i', $table_name));
        $required = ['id','timestamp','action','endpoint','method','ip_address','user_agent','request_params','response_code','response_message','execution_time'];
        if ($wpdb->last_error || array_diff($required, (array) $columns)) {
            return false;
        }
        update_option('wp_remote_control_directory_owner', 'supersite-mcp', false);
        update_option('wp_remote_control_schema_version', WPRC_PLUGIN_VERSION, false);

        // Apply a bounded default retention window during migrations.
        self::prune_logs($table_name);
        return true;
    }

    /**
     * Register a module instance
     */
    public function register_module($slug, $instance)
    {
        $this->modules[$slug] = $instance;
    }

    /**
     * Get registered modules
     */
    public function get_registered_modules()
    {
        return $this->modules;
    }

    /**
     * Get the plugin version
     */
    public function get_version()
    {
        return $this->plugin_version;
    }

    // ===== CORE REST ROUTES =====

    public function register_core_routes()
    {
        // Health Check (always on)
        register_rest_route('wp-remote-control/v1', '/health', array(
            'methods' => 'GET',
            'callback' => array($this, 'health_check'),
            'permission_callback' => array($this, 'verify_api_key'),
            'args' => array()
        ));

        // Capabilities Manifest. Since 2.4.0 it needs the key: it names the
        // WordPress version and the switched-on modules, which should not be
        // public.
        register_rest_route('wp-remote-control/v1', '/capabilities', array(
            'methods' => 'GET',
            'callback' => array($this, 'get_capabilities_manifest'),
            'permission_callback' => array($this, 'verify_api_key'),
            'args' => array()
        ));

        // Rate Limit Management
        register_rest_route('wp-remote-control/v1', '/rate-limit', array(
            'methods' => 'GET,DELETE',
            'callback' => array($this, 'rate_limit_management'),
            'permission_callback' => array($this, 'verify_api_key'),
            'args' => array()
        ));

        // Let modules register their routes
        foreach ($this->modules as $slug => $module) {
            if (method_exists($module, 'register_routes')) {
                $module->register_routes($this);
            }
        }
    }

    // ===== AUTHENTICATION =====

    public function verify_api_key($request)
    {
        $local = wp_get_environment_type() === 'local'
            && in_array(wp_parse_url(home_url(), PHP_URL_HOST), ['127.0.0.1','[::1]','localhost'], true)
            && in_array($_SERVER['REMOTE_ADDR'] ?? '', ['127.0.0.1','::1'], true);
        if (is_multisite() || (!$local && !is_ssl())) {
            return new WP_Error('wprc_transport', 'Use HTTPS on a single WordPress site.', ['status' => 403]);
        }
        $auth_header = $request->get_header('Authorization');
        $token = '';

        if (is_string($auth_header) && preg_match('/^Bearer\s+(\S+)$/', trim($auth_header), $matches)) {
            $token = $matches[1];
        }

        $candidate = $this->api_key_is_hash ? hash('sha256', $token) : $token;
        $token_valid = $token !== '' && hash_equals($this->api_key, $candidate);
        $is_authenticated_reset = $token_valid
            && strtolower(untrailingslashit($request->get_route())) === '/wp-remote-control/v1/rate-limit'
            && $request->get_method() === 'DELETE';

        // Count invalid attempts as well as valid traffic, once per request. A
        // valid rate-limit reset may bypass its own lockout so recovery
        // remains possible.
        if (!$is_authenticated_reset && !isset($this->rate_counted_requests[$request])) {
            $this->rate_counted_requests[$request] = true;
            $rate_check = $this->check_rate_limit($request);
            if (is_wp_error($rate_check)) {
                return $rate_check;
            }
        }

        if (!$token_valid) {
            if ($auth_header) {
                WPRC_Security_Events::denied('api_key');
            }
            return new WP_Error(
                'wprc_invalid_api_key',
                'A valid Bearer token is required.',
                array('status' => 401)
            );
        }

        if (!WPRC_Key_Review::assigned()) {
            return new WP_Error('wprc_key_unassigned', 'Assign this key in Settings > SuperSite MCP.', ['status'=>403]);
        }
        $slug = WPRC_Module_Loader::module_for_route($request->get_route());
        if ($slug !== null) {
            $seen = [];
            foreach ([$request->get_query_params(), $request->get_body_params(), $request->get_json_params()] as $input) {
                if ($input === null) {
                    continue;
                }
                if (!is_array($input) || array_intersect_key($seen, $input)) {
                    return new WP_Error('wprc_duplicate_input', 'Provide each parameter once.', ['status'=>400]);
                }
                $seen += $input;
            }
            foreach ($request->get_params() as $field => $value) {
                if (!is_string($field) || $value === null || $request->get_param($field) !== $value
                    || (is_array($value) && !in_array($field, ['args','items'], true))
                    || ($field === 'items' && is_array($value) && array_filter($value, 'is_string') !== $value)) {
                    return new WP_Error('wprc_invalid_field', 'Invalid request field.', ['status'=>400]);
                }
            }
            if (!WPRC_Key_Review::allowed($request, $slug)) {
                return new WP_Error('wprc_key_owner', 'An administrator must assign this key and have permission for the action.', ['status'=>403]);
            }
        }
        // The authenticated rate-limit reset only clears this plugin's own
        // counters, so it stays available on read-only sites for recovery.
        $download = $slug === 'backups' && $request->get_param('action') === 'download';
        if (($request->get_method() !== 'GET' || $download) && !$is_authenticated_reset) {
            if (!self::remote_writes_enabled()) {
                return new WP_Error(
                    'wprc_remote_writes_disabled',
                    'Remote write operations are disabled in SuperSite MCP settings.',
                    array('status' => 403)
                );
            }

            $modules = WPRC_Module_Loader::get_available_modules();
            if ($slug === null || !isset($this->modules[$slug]) || !$modules[$slug]['writes']) {
                return new WP_Error('wprc_read_only', 'No writable module for this request.', ['status' => 403]);
            }
            if (!WPRC_Module_Loader::module_allows_writes($slug)) {
                return new WP_Error(
                    'wprc_module_writes_disabled',
                    'Changes through ' . $modules[$slug]['label'] . ' are switched off in SuperSite MCP settings ("Allow changes").',
                    array('status' => 403)
                );
            }
        }

        return true;
    }

    /**
     * Whether "Remote changes" is on (the option, or the constant when set).
     * Public so modules can apply the same rule to sensitive reads, such as
     * downloading a backup.
     */
    public static function remote_writes_enabled()
    {
        if (defined('WP_REMOTE_CONTROL_ENABLE_WRITES')) {
            return (bool) WP_REMOTE_CONTROL_ENABLE_WRITES;
        }

        return (bool) get_option('wp_remote_control_write_enabled', false);
    }

    // WordPress repeats permission checks when building the Allow header.
    // Consume approvals only at dispatch, never in those checks.
    public function review_key_request($result, $request, $route, $handler)
    {
        if ($result !== null || ($handler['permission_callback'] ?? null) !== [$this, 'verify_api_key']) {
            return $result;
        }
        $slug = WPRC_Module_Loader::module_for_route($request->get_route());
        if (!$slug || ($request->get_method() === 'GET' && !($slug === 'backups' && $request->get_param('action') === 'download'))) {
            return $result;
        }
        $review = WPRC_Key_Review::authorize($request, $slug);
        return $review === true ? null : $review;
    }

    public static function endpoint($name)
    {
        return wp_make_link_relative(rest_url('wp-remote-control/v1/' . $name));
    }

    // ===== RATE LIMITING =====

    private function check_rate_limit($request)
    {
        $ip = $this->get_client_ip();
        $rate_key = 'wprc_rate_' . md5($ip);
        $lockout_key = 'wprc_lockout_' . md5($ip);

        $lockout_until = get_transient($lockout_key);
        if ($lockout_until !== false) {
            $remaining = $lockout_until - time();
            if ($remaining > 0) {
                return new WP_Error(
                    'rate_limit_exceeded',
                    'Rate limit exceeded. Try again in ' . $remaining . ' seconds.',
                    array('status' => 429, 'retry_after' => $remaining)
                );
            }
            delete_transient($lockout_key);
        }

        $rate_data = get_transient($rate_key);
        if ($rate_data === false) {
            $rate_data = array('count' => 1, 'window_start' => time());
            set_transient($rate_key, $rate_data, $this->rate_limit_window);
            return true;
        }

        $elapsed = time() - $rate_data['window_start'];
        if ($elapsed >= $this->rate_limit_window) {
            $rate_data = array('count' => 1, 'window_start' => time());
            set_transient($rate_key, $rate_data, $this->rate_limit_window);
            return true;
        }

        $rate_data['count']++;
        set_transient($rate_key, $rate_data, $this->rate_limit_window);

        if ($rate_data['count'] > $this->rate_limit_requests) {
            $lockout_until = time() + $this->rate_limit_lockout;
            set_transient($lockout_key, $lockout_until, $this->rate_limit_lockout);
            return new WP_Error(
                'rate_limit_exceeded',
                'Rate limit exceeded. Locked out for ' . $this->rate_limit_lockout . ' seconds.',
                array('status' => 429, 'retry_after' => $this->rate_limit_lockout)
            );
        }

        return true;
    }

    public function get_client_ip()
    {
        $remote_ip = isset($_SERVER['REMOTE_ADDR']) ? trim(sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR']))) : '';

        /**
         * Allow a host to supply a verified client address only after it has
         * configured a trusted reverse proxy. Forwarded headers are not trusted
         * by default because clients can spoof them when the origin is public.
         */
        $remote_ip = filter_var($remote_ip, FILTER_VALIDATE_IP) ?: 'unknown';
        $addresses = ['REMOTE_ADDR' => $remote_ip];
        foreach (['HTTP_CF_CONNECTING_IP','HTTP_X_REAL_IP','HTTP_X_FORWARDED_FOR'] as $name) {
            $value = isset($_SERVER[$name]) && is_string($_SERVER[$name]) ? sanitize_text_field(wp_unslash($_SERVER[$name])) : '';
            if ($value === '' || strlen($value) > 1024) {
                continue;
            }
            $list = array_map('trim', explode(',', $value));
            if (count($list) > 1 && $name !== 'HTTP_X_FORWARDED_FOR') {
                continue;
            }
            foreach ($list as $address) {
                if (!filter_var($address, FILTER_VALIDATE_IP)) {
                    continue 2;
                }
            }
            $addresses[$name] = implode(', ', $list);
        }
        $ip = apply_filters('wp_remote_control_client_ip', $remote_ip, $addresses);
        $ip = is_string($ip) ? trim($ip) : $remote_ip;

        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return 'unknown';
        }

        return $ip;
    }

    public function rate_limit_management($request)
    {
        $method = $request->get_method();
        switch ($method) {
            case 'GET':
                return $this->get_rate_limit_status($request);
            case 'DELETE':
                return $this->reset_rate_limit($request);
            default:
                return new WP_REST_Response(array('error' => 'Method not supported'), 405);
        }
    }

    public function get_rate_limit_status($request)
    {
        $ip = $this->get_client_ip();
        $rate_key = 'wprc_rate_' . md5($ip);
        $lockout_key = 'wprc_lockout_' . md5($ip);
        $rate_data = get_transient($rate_key);
        $lockout_until = get_transient($lockout_key);

        $is_locked = false;
        $lockout_remaining = 0;
        if ($lockout_until !== false && $lockout_until > time()) {
            $is_locked = true;
            $lockout_remaining = $lockout_until - time();
        }

        $requests_made = 0;
        $requests_remaining = $this->rate_limit_requests;
        $window_resets_in = $this->rate_limit_window;
        if ($rate_data !== false) {
            $requests_made = $rate_data['count'];
            $requests_remaining = max(0, $this->rate_limit_requests - $rate_data['count']);
            $elapsed = time() - $rate_data['window_start'];
            $window_resets_in = max(0, $this->rate_limit_window - $elapsed);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'rate_limit' => array(
                'limit' => $this->rate_limit_requests,
                'window_seconds' => $this->rate_limit_window,
                'requests_made' => $requests_made,
                'requests_remaining' => $requests_remaining,
                'window_resets_in' => $window_resets_in
            ),
            'lockout' => array(
                'is_locked' => $is_locked,
                'lockout_duration' => $this->rate_limit_lockout,
                'remaining_seconds' => $lockout_remaining
            ),
            'client_ip' => $ip
        ), 200);
    }

    public function reset_rate_limit($request)
    {
        $ip = $this->get_client_ip();
        if ($request->has_param('ip') && $request->get_param('ip') !== $ip) {
            return new WP_REST_Response(['error' => 'You can only reset your own rate limit.'], 403);
        }
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return new WP_REST_Response(array('error' => 'A valid IP address is required'), 400);
        }
        $rate_key = 'wprc_rate_' . md5($ip);
        $lockout_key = 'wprc_lockout_' . md5($ip);
        delete_transient($rate_key);
        delete_transient($lockout_key);
        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'Rate limit reset for IP: ' . $ip
        ), 200);
    }

    // ===== HEALTH CHECK =====

    public function health_check($request)
    {
        return new WP_REST_Response(array(
            'status' => 'healthy',
            'version' => $this->plugin_version,
            'wordpress_version' => get_bloginfo('version'),
            'php_version' => PHP_VERSION,
            'api_key_status' => 'valid',
            'remote_writes_enabled' => self::remote_writes_enabled(),
            'mu_bridge_installed' => file_exists(WPRC_Paths::legacy_bridge()),
            'enabled_modules' => array_keys($this->modules),
            'timestamp' => current_time('c')
        ), 200);
    }

    // ===== CAPABILITIES MANIFEST =====

    public function get_capabilities_manifest($request)
    {
        $capabilities = array();

        // Always include health check
        $capabilities[] = array(
            'id' => 'wp-remote-control/health-check',
            'endpoint' => self::endpoint('health'),
            'label' => 'Health Check',
            'description' => 'Check site health status and system information',
            'methods' => array('GET'),
            'auth_required' => true,
            'auth_type' => 'bearer'
        );

        // Add capabilities from loaded modules
        foreach ($this->modules as $slug => $module) {
            if (method_exists($module, 'get_capabilities')) {
                $module_caps = $module->get_capabilities();
                foreach ($module_caps as $cap) {
                    $capabilities[] = $cap;
                }
            }
        }

        return new WP_REST_Response(array(
            'plugin' => 'wp-remote-control',
            'version' => $this->plugin_version,
            'namespace' => 'wp-remote-control/v1',
            'wordpress_version' => get_bloginfo('version'),
            'authentication' => array(
                'type' => 'bearer',
                'header' => 'Authorization',
                'format' => 'Bearer {api_key}'
            ),
            'rate_limiting' => array(
                'enabled' => true,
                'requests_per_window' => $this->rate_limit_requests,
                'window_seconds' => $this->rate_limit_window
            ),
            'review' => ['changes_and_backup_downloads' => true, 'retry_header' => 'X-WPRC-Approval'],
            'capabilities' => $capabilities,
            'discovered_at' => current_time('c')
        ), 200);
    }

    /** Both diagnostics and backup sizing need a fresh inventory of this site's tables. */
    public static function site_table_status()
    {
        global $wpdb;
        $tables = $wpdb->get_results($wpdb->prepare(
            'SHOW TABLE STATUS LIKE %s', $wpdb->esc_like($wpdb->prefix) . '%'
        ), ARRAY_A);
        if ($wpdb->last_error || !is_array($tables)) {
            return [];
        }
        return array_values(array_filter($tables, static function ($row) use ($wpdb) {
            return isset($row['Name']) && str_starts_with($row['Name'], $wpdb->prefix);
        }));
    }

    // ===== LOGGING =====

    public function get_log_table_name()
    {
        return $this->log_table_name;
    }

    public function audit_rest_response($response, $server, $request)
    {
        if (stripos($request->get_route(), '/wp-remote-control/v1/') !== 0) {
            return $response;
        }

        $action = trim(str_ireplace('/wp-remote-control/v1/', '', $request->get_route()), '/');

        // Already-locked-out callers are not audited: they are not counted
        // against the rate limit, so logging them would let anyone grow the
        // table without bound.
        $status = $response instanceof WP_HTTP_Response ? $response->get_status() : 200;
        if ($status === 429) {
            return $response;
        }

        // Seconds since PHP started handling this request.
        $execution_time = isset($_SERVER['REQUEST_TIME_FLOAT'])
            ? round(microtime(true) - (float) $_SERVER['REQUEST_TIME_FLOAT'], 4)
            : null;
        $this->log_api_action($action ?: 'root', $request, $response, $execution_time);

        return $response;
    }

    /**
     * Mark every response from this namespace as uncacheable.
     *
     * Bearer requests have no logged-in user, so WordPress sends no cache
     * headers of its own. Some host proxies and page-cache plugins then store
     * authenticated responses and serve them to callers without a key.
     */
    public function send_no_cache_headers($response, $server, $request)
    {
        if (stripos($request->get_route(), '/wp-remote-control/v1/') !== 0 || !($response instanceof WP_HTTP_Response)) {
            return $response;
        }

        $response->header('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0, private');
        $response->header('Pragma', 'no-cache');
        $response->header('Expires', '0');
        // Honoured by LiteSpeed servers and the LiteSpeed Cache plugin.
        $response->header('X-LiteSpeed-Cache-Control', 'no-cache');

        return $response;
    }

    public static function api_log_count($action = '')
    {
        global $wpdb;
        $count = $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM %i WHERE action <> 'security_event' AND (%s = '' OR action = %s)",
            $wpdb->prefix . 'remote_control_logs', $action, $action
        ));
        return ($wpdb->last_error || $count === null) ? null : (int) $count;
    }

    private static function prune_logs($table_name)
    {
        global $wpdb;
        $removed = $wpdb->query($wpdb->prepare(
            "DELETE FROM %i WHERE timestamp < %s", $table_name,
            gmdate('Y-m-d H:i:s', time() - (90 * DAY_IN_SECONDS))
        ));
        if ($removed !== false) {
            set_transient('wprc_logs_pruned', 1, DAY_IN_SECONDS);
        }
    }

    public static function append_log($entry)
    {
        global $wpdb;
        $table = $wpdb->prefix . 'remote_control_logs';
        if (get_transient('wprc_logs_pruned') === false) {
            self::prune_logs($table);
        }
        $row = [
            'timestamp'=>current_time('mysql', true),
            'action'=>$entry['action'], 'endpoint'=>$entry['endpoint'], 'method'=>$entry['method'],
            'ip_address'=>$entry['ip_address'] ?? '', 'user_agent'=>'', 'request_params'=>'{}',
            'response_code'=>$entry['response_code'] ?? null, 'response_message'=>$entry['response_message'],
            'execution_time'=>$entry['execution_time'] ?? null,
        ];
        if (!$wpdb->insert($table, $row, ['%s','%s','%s','%s','%s','%s','%s','%d','%s','%f'])) {
            set_transient('wprc_log_unavailable', 1, DAY_IN_SECONDS);
        }
    }

    public function log_api_action($action, $request, $response = null, $execution_time = null)
    {
        $response_code = $response instanceof WP_HTTP_Response ? (int) $response->get_status() : 200;
        $response_message = get_status_header_desc($response_code);

        self::append_log([
            'action'=>sanitize_text_field($action),
            'endpoint'=>sanitize_text_field($request->get_route()),
            'method'=>sanitize_text_field($request->get_method()),
            'ip_address'=>sanitize_text_field($this->get_client_ip()),
            'response_code'=>$response_code,
            'response_message'=>sanitize_text_field($response_message),
            'execution_time'=>$execution_time,
        ]);
    }

}
