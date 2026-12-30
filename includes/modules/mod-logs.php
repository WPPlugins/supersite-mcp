<?php
if (!defined('ABSPATH')) { exit; }

class WPRC_Module_Logs
{
    private $log_table_name;

    public function register_routes($core)
    {
        $this->log_table_name = $core->get_log_table_name();

        register_rest_route('wp-remote-control/v1', '/logs', array(
            'methods'  => 'GET,DELETE',
            'callback' => array($this, 'handle'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/manage-logs',
            'endpoint' => WPRC_Core_API::endpoint('logs'),
            'label' => 'API Audit Logs',
            'description' => 'View redacted API audit logs (they can only be cleared in wp-admin)',
            'methods' => array('GET'),
            'auth_required' => true,
            'auth_type' => 'bearer'
        ));
    }

    public function handle($request)
    {
        if ($request->get_method() === 'GET') {
            return $this->get_logs($request);
        }
        if ($request->get_method() === 'DELETE') {
            return $this->clear_logs($request);
        }
        return new WP_REST_Response(array('error' => 'Method not allowed'), 405);
    }

    private function get_logs($request)
    {
        global $wpdb;

        $per_page = min(100, max(1, absint($request->get_param('per_page') ?: 50)));
        $page = max(1, absint($request->get_param('page') ?: 1));
        $action_filter = sanitize_text_field((string) $request->get_param('action'));
        $offset = ($page - 1) * $per_page;

        $total = WPRC_Core_API::api_log_count($action_filter);
        if ($total === null) {
            return new WP_REST_Response(['error'=>'Could not count API log entries.'], 500);
        }
        $logs = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT id, timestamp, action, endpoint, method, response_code, execution_time
                 FROM %i WHERE action <> 'security_event' AND (%s = '' OR action = %s)
                 ORDER BY timestamp DESC, id DESC LIMIT %d OFFSET %d",
                $this->log_table_name, $action_filter, $action_filter,
                $per_page,
                $offset
            ),
            ARRAY_A
        );

        if ($wpdb->last_error || !is_array($logs)) {
            return new WP_REST_Response(['error'=>'Could not read API log entries.'], 500);
        }
        return new WP_REST_Response(array(
            'success' => true,
            'logs' => $logs,
            'total' => $total,
            'page' => $page,
            'per_page' => $per_page,
            'pages' => (int) ceil($total / $per_page)
        ), 200);
    }

    /**
     * Clearing the log is not possible over the API: a leaked key could
     * otherwise erase its own trail. Rows older than 90 days are pruned
     * automatically, and an administrator can clear the log in wp-admin.
     */
    private function clear_logs($request)
    {
        return new WP_REST_Response(array(
            'error' => 'The API log can only be cleared in WordPress, under Settings > SuperSite MCP. Entries older than 90 days are removed automatically.',
            'code' => 'wprc_logs_admin_only'
        ), 403);
    }
}
