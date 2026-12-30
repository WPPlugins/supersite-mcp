<?php
if (!defined('ABSPATH')) { exit; }

class WPRC_Module_Database
{
    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/database', array(
            'methods'  => 'GET',
            'callback' => array($this, 'get_database_diagnostics'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/database-diagnostics',
            'endpoint' => WPRC_Core_API::endpoint('database'),
            'label' => 'Database Overview',
            'description' => 'Read bounded database health and size information; arbitrary SQL is not supported',
            'methods' => array('GET'),
            'auth_required' => true,
            'auth_type' => 'bearer'
        ));
    }

    public function get_database_diagnostics($request)
    {
        global $wpdb;

        $tables = WPRC_Core_API::site_table_status();
        if (!$tables) {
            return new WP_REST_Response(['error'=>'Could not read the site table inventory.'], 500);
        }
        $table_count = 0;
        $data_bytes = 0;
        $index_bytes = 0;
        foreach ((array) $tables as $table) {
            $table_count++;
            $data_bytes += isset($table['Data_length']) ? (int) $table['Data_length'] : 0;
            $index_bytes += isset($table['Index_length']) ? (int) $table['Index_length'] : 0;
        }

        return new WP_REST_Response(array(
            'success' => true,
            'database_info' => array(
                'version' => $wpdb->db_version(),
                'wordpress_table_count' => $table_count,
                'data_bytes' => $data_bytes,
                'index_bytes' => $index_bytes,
                'total_bytes' => $data_bytes + $index_bytes,
            ),
            'limitations' => array(
                'scope' => 'WordPress-prefixed tables only',
                'arbitrary_sql' => false,
                'mutations' => false,
            ),
        ), 200);
    }
}
