<?php
if (!defined('ABSPATH')) { exit; }

class WPRC_Module_Plugins
{
    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/plugins', array(
            'methods'  => 'GET,POST,PUT,DELETE',
            'callback' => array($this, 'handle'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/manage-plugins',
            'endpoint' => WPRC_Core_API::endpoint('plugins'),
            'label' => 'Plugin Management',
            'description' => 'List, activate, deactivate, and delete plugins',
            'methods' => array('GET', 'POST', 'PUT', 'DELETE'),
            'auth_required' => true,
            'auth_type' => 'bearer'
        ));
    }

    public function handle($request)
    {
        $method = $request->get_method();
        $action = $request->get_param('action');

        switch ($method) {
            case 'GET':
                $response = $this->get_plugins($request);
                break;
            case 'POST':
                $response = $this->activate_plugin($request);
                break;
            case 'PUT':
                $response = $this->deactivate_plugin($request);
                break;
            case 'DELETE':
                // DELETE can be deactivate or delete based on action param
                if ($action === 'delete') {
                    $response = $this->delete_plugin($request);
                } else {
                    $response = $this->deactivate_plugin($request);
                }
                break;
            default:
                $response = new WP_REST_Response(array('error' => 'Method not allowed'), 405);
        }

        return $response;
    }

    private function get_plugins($request)
    {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $plugins = get_plugins();
        $active_plugins = get_option('active_plugins', array());

        $plugin_list = array();
        foreach ($plugins as $plugin_file => $plugin_data) {
            $plugin_list[] = array(
                'file' => $plugin_file,
                'name' => $plugin_data['Name'],
                'description' => $plugin_data['Description'],
                'version' => $plugin_data['Version'],
                'active' => in_array($plugin_file, $active_plugins)
            );
        }

        return new WP_REST_Response(array(
            'success' => true,
            'plugins' => $plugin_list,
            'total' => count($plugins),
            'active' => count($active_plugins)
        ), 200);
    }

    private function activate_plugin($request)
    {
        if (!function_exists('activate_plugin')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $plugin = $request->get_param('plugin');
        if (!is_string($plugin) || !$plugin) {
            return new WP_REST_Response(array('error' => 'Plugin file required'), 400);
        }
        $result = activate_plugin($plugin);

        if (is_wp_error($result)) {
            return new WP_REST_Response(array('error' => $result->get_error_message()), 500);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'Plugin activated successfully'
        ), 200);
    }

    private function deactivate_plugin($request)
    {
        if (!function_exists('deactivate_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $plugin = $request->get_param('plugin');
        if (!is_string($plugin) || !$plugin) {
            return new WP_REST_Response(array('error' => 'Plugin file required'), 400);
        }

        if ($this->is_own_plugin($plugin)) {
            return $this->own_plugin_refusal('switch itself off');
        }

        deactivate_plugins($plugin);

        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'Plugin deactivated successfully'
        ), 200);
    }

    private function delete_plugin($request)
    {
        if (!wp_is_file_mod_allowed('delete_plugins')) {
            return new WP_REST_Response(array('error' => 'Host policy prevents file changes'), 403);
        }

        // Check each file on its own: in REST requests plugin.php is often
        // loaded already while file.php (request_filesystem_credentials(),
        // which delete_plugins() calls) is not.
        if (!function_exists('delete_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        if (!function_exists('request_filesystem_credentials')) {
            require_once ABSPATH . 'wp-admin/includes/file.php';
        }

        $plugin = $request->get_param('plugin');
        if (!is_string($plugin) || !$plugin) {
            return new WP_REST_Response(array('error' => 'Plugin file required'), 400);
        }
        if ($this->is_own_plugin($plugin)) {
            return $this->own_plugin_refusal('delete itself');
        }
        if ($request->get_param('confirm') !== 'DELETE_PLUGIN') {
            return new WP_REST_Response(array('error' => 'Plugin deletion requires confirm=DELETE_PLUGIN'), 400);
        }

        // Check if plugin exists
        $all_plugins = get_plugins();
        if (!isset($all_plugins[$plugin])) {
            return new WP_REST_Response(array('error' => 'Plugin not found'), 404);
        }

        // Deactivate first if active
        if (is_plugin_active($plugin)) {
            deactivate_plugins($plugin);
        }

        // Delete the plugin
        $result = delete_plugins(array($plugin));

        if (is_wp_error($result)) {
            return new WP_REST_Response(array('error' => $result->get_error_message()), 500);
        }

        if ($result === false) {
            return new WP_REST_Response(array('error' => 'Failed to delete plugin'), 500);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'Plugin deleted successfully',
            'plugin' => $plugin
        ), 200);
    }

    /**
     * Whether a plugin file is SuperSite MCP itself. Switching it off or
     * deleting it remotely would cut off the API with no way back except
     * wp-admin.
     */
    private function is_own_plugin($plugin)
    {
        $own = plugin_basename(WPRC_PLUGIN_FILE);
        return plugin_basename(trim($plugin)) === $own;
    }

    private function own_plugin_refusal($action)
    {
        return new WP_REST_Response(array(
            'error' => 'SuperSite MCP cannot ' . $action . ' remotely: the dashboard would lose access to this site. Do this in wp-admin instead.',
            'code' => 'wprc_own_plugin'
        ), 409);
    }
}
