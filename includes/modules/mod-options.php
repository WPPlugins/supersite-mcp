<?php
if (!defined('ABSPATH')) { exit; }

class WPRC_Module_Options
{
    private $allowed_options = array(
        'blogname',
        'blogdescription',
        'blog_public',
        'date_format',
        'time_format',
        'timezone_string',
        'start_of_week',
        'posts_per_page',
        'default_comment_status',
    );

    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/options', array(
            'methods'  => 'GET,POST',
            'callback' => array($this, 'handle'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/manage-options',
            'endpoint' => WPRC_Core_API::endpoint('options'),
            'label' => 'Safe Options',
            'description' => 'Read and update an allowlist of non-secret WordPress options',
            'methods' => array('GET', 'POST'),
            'auth_required' => true,
            'auth_type' => 'bearer'
        ));
    }

    public function handle($request)
    {
        if ($request->get_method() === 'GET') {
            return $this->get_options($request);
        }

        if ($request->get_method() === 'POST') {
            return $this->update_safe_option($request);
        }

        return new WP_REST_Response(array('error' => 'Method not allowed'), 405);
    }

    private function get_options($request)
    {
        $requested_name = sanitize_key((string) $request->get_param('name'));
        if ($requested_name !== '' && !$this->is_allowed($requested_name)) {
            return new WP_REST_Response(array('error' => 'Option is not available through the remote API'), 403);
        }

        $names = $requested_name === '' ? $this->allowed_options : array($requested_name);
        $options = array();

        foreach ($names as $name) {
            $options[] = array(
                'name' => $name,
                'value' => get_option($name),
            );
        }

        return new WP_REST_Response(array(
            'success' => true,
            'options' => $options,
            'total' => count($options),
            'allowed_options' => $this->allowed_options,
        ), 200);
    }

    private function update_safe_option($request)
    {
        $name = sanitize_key((string) $request->get_param('name'));
        if (!$this->is_allowed($name)) {
            return new WP_REST_Response(array('error' => 'Option is not available through the remote API'), 403);
        }

        if (!$request->has_param('value')) {
            return new WP_REST_Response(array('error' => 'Option value is required'), 400);
        }

        $value = $this->sanitize_value($name, $request->get_param('value'));
        if (is_wp_error($value)) {
            return new WP_REST_Response(array('error' => $value->get_error_message()), 400);
        }

        $changed = update_option($name, $value);

        return new WP_REST_Response(array(
            'success' => true,
            'changed' => (bool) $changed,
            'name' => $name,
            'value' => get_option($name),
        ), 200);
    }

    private function is_allowed($name)
    {
        return in_array($name, $this->allowed_options, true);
    }

    private function sanitize_value($name, $value)
    {
        switch ($name) {
            case 'blog_public':
                return rest_sanitize_boolean($value) ? '1' : '0';
            case 'start_of_week':
                return min(6, max(0, absint($value)));
            case 'posts_per_page':
                return min(100, max(1, absint($value)));
            case 'default_comment_status':
                return in_array($value, array('open', 'closed'), true)
                    ? $value
                    : new WP_Error('invalid_value', 'Comment status must be open or closed.');
            case 'timezone_string':
                $timezone = sanitize_text_field($value);
                return in_array($timezone, timezone_identifiers_list(), true)
                    ? $timezone
                    : new WP_Error('invalid_value', 'Use a valid timezone identifier.');
            case 'date_format':
            case 'time_format':
                return substr(sanitize_text_field($value), 0, 50);
            default:
                return sanitize_text_field($value);
        }
    }
}
