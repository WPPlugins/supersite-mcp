<?php
if (!defined('ABSPATH')) { exit; }

class WPRC_Module_Themes
{
    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/themes', array(
            'methods'  => 'GET,POST,DELETE',
            'callback' => array($this, 'handle'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/manage-themes',
            'endpoint' => WPRC_Core_API::endpoint('themes'),
            'label' => 'Theme Management',
            'description' => 'Activate, switch, and delete themes',
            'methods' => array('GET', 'POST', 'DELETE'),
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
                $response = $this->get_themes($request);
                break;
            case 'POST':
                $response = $this->activate_theme($request);
                break;
            case 'DELETE':
                if ($action === 'delete') {
                    $response = $this->delete_theme($request);
                } else {
                    $response = new WP_REST_Response(array('error' => 'Use action=delete to delete a theme'), 400);
                }
                break;
            default:
                $response = new WP_REST_Response(array('error' => 'Method not allowed'), 405);
        }

        return $response;
    }

    private function get_themes($request)
    {
        $themes = wp_get_themes();
        // The active theme is the stylesheet; when it is a child theme,
        // get_template() is its parent, which is in use but not active.
        $active_theme = get_stylesheet();
        $active_template = get_template();

        $theme_list = array();
        foreach ($themes as $theme_slug => $theme_data) {
            $theme_list[] = array(
                'slug' => $theme_slug,
                'name' => $theme_data->get('Name'),
                'description' => $theme_data->get('Description'),
                'version' => $theme_data->get('Version'),
                'active' => ($theme_slug === $active_theme),
                'parent_of_active' => ($theme_slug === $active_template && $active_template !== $active_theme)
            );
        }

        return new WP_REST_Response(array(
            'success' => true,
            'themes' => $theme_list,
            'total' => count($themes),
            'active' => $active_theme,
            'active_template' => $active_template
        ), 200);
    }

    private function activate_theme($request)
    {
        $theme = $request->get_param('theme');
        if (!is_string($theme) || !$theme) {
            return new WP_REST_Response(array('error' => 'Theme slug required'), 400);
        }

        // switch_theme() does not validate its argument; a missing or broken
        // theme (e.g. a child without its parent) would leave the site unthemed.
        $installed = wp_get_themes();
        if (!isset($installed[$theme])) {
            return new WP_REST_Response(array('error' => 'Theme not found'), 404);
        }
        $theme_object = $installed[$theme];
        if (!$theme_object->exists() || !$theme_object->is_allowed()) {
            return new WP_REST_Response(array('error' => 'Theme not found'), 404);
        }
        if ($theme_object->errors()) {
            return new WP_REST_Response(array('error' => $theme_object->errors()->get_error_message()), 400);
        }

        switch_theme($theme_object->get_stylesheet());

        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'Theme activated successfully'
        ), 200);
    }

    private function delete_theme($request)
    {
        if (!wp_is_file_mod_allowed('delete_themes')) {
            return new WP_REST_Response(array('error' => 'Host policy prevents file changes'), 403);
        }

        // Check each file on its own: another plugin may have loaded
        // theme.php already while file.php (request_filesystem_credentials(),
        // which delete_theme() calls) is not loaded.
        if (!function_exists('delete_theme')) {
            require_once ABSPATH . 'wp-admin/includes/theme.php';
        }
        if (!function_exists('request_filesystem_credentials')) {
            require_once ABSPATH . 'wp-admin/includes/file.php';
        }

        $theme = $request->get_param('theme');
        if (!is_string($theme) || !$theme) {
            return new WP_REST_Response(array('error' => 'Theme slug required'), 400);
        }
        if ($request->get_param('confirm') !== 'DELETE_THEME') {
            return new WP_REST_Response(array('error' => 'Theme deletion requires confirm=DELETE_THEME'), 400);
        }

        // Check if theme exists
        $all_themes = wp_get_themes();
        if (!isset($all_themes[$theme])) {
            return new WP_REST_Response(array('error' => 'Theme not found'), 404);
        }

        // The active theme is get_stylesheet(); when it is a child theme,
        // get_template() is its parent. Neither may be deleted.
        if ($theme === get_stylesheet()) {
            return new WP_REST_Response(array('error' => 'Cannot delete the active theme. Switch to another theme first.'), 400);
        }
        if ($theme === get_template()) {
            return new WP_REST_Response(array('error' => 'Cannot delete a parent theme of the active child theme.'), 400);
        }

        // Delete the theme
        $result = delete_theme($theme);

        if (is_wp_error($result)) {
            return new WP_REST_Response(array('error' => $result->get_error_message()), 500);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'Theme deleted successfully',
            'theme' => $theme
        ), 200);
    }
}
