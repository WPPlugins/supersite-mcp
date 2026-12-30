<?php
if (!defined('ABSPATH')) { exit; }

class WPRC_Module_System
{
    private $max_log_bytes = 209715;

    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/system', array(
            'methods'  => 'GET',
            'callback' => array($this, 'get_system_info'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/system-info',
            'endpoint' => WPRC_Core_API::endpoint('system'),
            'label' => 'System Information',
            'description' => 'View bounded system information and a redacted debug-log tail',
            'methods' => array('GET'),
            'auth_required' => true,
            'auth_type' => 'bearer'
        ));
    }

    public function get_system_info($request)
    {
        $action = $request->get_param('action') ?: 'overview';

        if ($action === 'overview') {
            return new WP_REST_Response(array(
                'success' => true,
                'system_info' => array(
                    'wordpress_version' => get_bloginfo('version'),
                    'php_version' => PHP_VERSION,
                    'mysql_version' => $this->get_mysql_version(),
                    'memory_limit' => ini_get('memory_limit'),
                    'max_execution_time' => ini_get('max_execution_time'),
                    'upload_max_filesize' => ini_get('upload_max_filesize'),
                    'debug_mode' => defined('WP_DEBUG') && WP_DEBUG,
                    'debug_log' => defined('WP_DEBUG_LOG') && WP_DEBUG_LOG,
                    'site_url' => get_site_url(),
                    'home_url' => get_home_url()
                )
            ), 200);
        }

        if ($action === 'debug_log') {
            return $this->get_debug_log_tail();
        }

        return new WP_REST_Response(array('error' => 'Unknown system action'), 400);
    }

    /**
     * The file WordPress writes its debug log to: the path in WP_DEBUG_LOG
     * when that holds one, otherwise wp-content/debug.log. This matches
     * wp_debug_mode().
     */
    private function debug_log_path()
    {
        if (defined('WP_DEBUG_LOG') && is_string(WP_DEBUG_LOG)
            && !in_array(strtolower(trim(WP_DEBUG_LOG)), array('', 'true', '1', 'false', '0'), true)) {
            return array(WP_DEBUG_LOG, 'WP_DEBUG_LOG');
        }
        return array(path_join(WPRC_Paths::content(), 'debug.log'), 'wp-content/debug.log');
    }

    private function get_debug_log_tail()
    {
        if (!defined('WP_REMOTE_CONTROL_ALLOW_LOG_READS') || WP_REMOTE_CONTROL_ALLOW_LOG_READS !== true) {
            return new WP_REST_Response(array('error' => 'Remote diagnostic log reads are disabled'), 403);
        }
        list($debug_log_path, $source) = $this->debug_log_path();
        if (!is_file($debug_log_path) || !is_readable($debug_log_path)) {
            $where = $source === 'WP_DEBUG_LOG' ? 'at the path set in WP_DEBUG_LOG' : 'at wp-content/debug.log';
            return new WP_REST_Response(array('error' => 'Debug log not found ' . $where), 404);
        }

        $size = (int) filesize($debug_log_path);
        $handle = fopen($debug_log_path, 'rb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- WP_Filesystem lacks bounded offset reads.
        if ($handle === false) {
            return new WP_REST_Response(array('error' => 'Debug log is not readable'), 500);
        }

        $offset = max(0, $size - $this->max_log_bytes);
        if ($offset > 0) {
            fseek($handle, $offset);
        }
        $content = (string) stream_get_contents($handle, $this->max_log_bytes);
        fclose($handle); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- WP_Filesystem lacks bounded offset reads.

        $content = preg_replace(
            array(
                '/(authorization\\s*[:=]\\s*bearer\\s+)[^\\s]+/i',
                '/((?:api[_-]?key|password|secret|token)\\s*[:=]\\s*)[^\\s,;]+/i',
            ),
            '$1[REDACTED]',
            $content
        );

        return new WP_REST_Response(array(
            'success' => true,
            'debug_log' => $content,
            'size' => $size,
            'truncated' => $offset > 0,
            'source' => $source,
        ), 200);
    }

    private function get_mysql_version()
    {
        global $wpdb;
        return $wpdb->db_version();
    }
}
