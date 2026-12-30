<?php
if (!defined('ABSPATH')) { exit; }

class WPRC_Module_Menus
{
    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/menus', array(
            'methods'  => 'GET,POST,PUT,DELETE',
            'callback' => array($this, 'handle'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/manage-menus',
            'endpoint' => WPRC_Core_API::endpoint('menus'),
            'label' => 'Menu Management',
            'description' => 'Manage navigation menus and menu items',
            'methods' => array('GET', 'POST', 'PUT', 'DELETE'),
            'auth_required' => true,
            'auth_type' => 'bearer'
        ));
    }

    public function handle($request)
    {
        $method = $request->get_method();

        if (in_array($method, array('POST', 'PUT'), true)) {
            $url = $request->get_param('url');
            if ($url !== null && (!is_string($url) || ($url !== '' && !esc_url_raw($url, array('http', 'https', 'tel', 'mailto'))))) {
                return new WP_REST_Response(array('error' => 'Invalid menu URL'), 400);
            }
        }
        switch ($method) {
            case 'GET':
                $response = $this->get_menus($request);
                break;
            case 'POST':
                $response = $this->create_menu_item($request);
                break;
            case 'PUT':
                $response = $this->update_menu($request);
                break;
            case 'DELETE':
                $response = $this->delete_menu_item($request);
                break;
            default:
                $response = new WP_REST_Response(array('error' => 'Method not allowed'), 405);
        }

        return $response;
    }

    private function get_menus($request)
    {
        $menu_id = $request->get_param('id');
        $menu_slug = $request->get_param('slug');

        // Get all menus
        if (!$menu_id && !$menu_slug) {
            $menus = wp_get_nav_menus();
            $result = array();
            foreach ($menus as $menu) {
                $result[] = array(
                    'id' => $menu->term_id,
                    'name' => $menu->name,
                    'slug' => $menu->slug,
                    'count' => $menu->count
                );
            }

            // Also get menu locations
            $locations = get_nav_menu_locations();
            $registered = get_registered_nav_menus();

            return new WP_REST_Response(array(
                'success' => true,
                'menus' => $result,
                'locations' => $locations,
                'registered_locations' => $registered,
                // Block themes keep menus as Navigation posts edited in the
                // Site Editor. They are listed here read-only.
                'block_theme' => function_exists('wp_is_block_theme') && wp_is_block_theme(),
                'navigation_menus' => $this->get_block_navigation_menus()
            ), 200);
        }

        // Get specific menu items
        $menu = wp_get_nav_menu_object($menu_id ? $menu_id : $menu_slug);
        if (!$menu) {
            return new WP_REST_Response(array('error' => 'Menu not found'), 404);
        }
        $items = wp_get_nav_menu_items($menu->term_id);
        if (!is_array($items)) {
            $items = array();
        }

        $result = array();
        foreach ($items as $item) {
            $result[] = array(
                'id' => $item->ID,
                'title' => $item->title,
                'url' => $item->url,
                'type' => $item->type,
                'object' => $item->object,
                'object_id' => $item->object_id,
                'parent' => $item->menu_item_parent,
                'order' => $item->menu_order
            );
        }

        return new WP_REST_Response(array(
            'success' => true,
            'items' => $result
        ), 200);
    }

    private function create_menu_item($request)
    {
        $menu_id = $request->get_param('menu_id');
        $title = $request->get_param('title');
        $url = $request->get_param('url');

        // Create new menu
        if ($request->get_param('action') === 'create_menu') {
            $name = $request->get_param('name');
            if (!$name) {
                return new WP_REST_Response(array('error' => 'Menu name is required'), 400);
            }
            $menu_id = wp_create_nav_menu(wp_slash(sanitize_text_field($name)));
            if (is_wp_error($menu_id)) {
                return new WP_REST_Response(array('error' => $menu_id->get_error_message()), 400);
            }
            return new WP_REST_Response(array(
                'success' => true,
                'message' => 'Menu created successfully',
                'menu_id' => $menu_id
            ), 201);
        }

        if (!$menu_id || !$title) {
            return new WP_REST_Response(array('error' => 'Menu ID and title are required'), 400);
        }

        $type = $request->get_param('type') ?: ($request->get_param('object_id') ? 'post_type' : 'custom');
        $object = $request->get_param('object') ?: 'page';
        if (!in_array($type, array('custom', 'post_type', 'post_type_archive', 'taxonomy'), true)
            || !is_string($object) || sanitize_key($object) !== $object) {
            return new WP_REST_Response(array('error' => 'Invalid menu item type or object'), 400);
        }
        $item_data = array(
            'menu-item-title' => sanitize_text_field($title),
            'menu-item-url' => esc_url_raw($url ?: '#', array('http', 'https', 'tel', 'mailto')),
            'menu-item-status' => 'publish',
            'menu-item-type' => $type
        );

        if ($request->get_param('object_id')) {
            $item_data['menu-item-object-id'] = intval($request->get_param('object_id'));
            $item_data['menu-item-object'] = $object;
        }

        if ($request->get_param('parent')) {
            $item_data['menu-item-parent-id'] = intval($request->get_param('parent'));
        }

        // Menu items are stored through functions that unslash their input.
        $item_id = wp_update_nav_menu_item($menu_id, 0, wp_slash($item_data));

        if (is_wp_error($item_id)) {
            return new WP_REST_Response(array('error' => $item_id->get_error_message()), 400);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'Menu item created successfully',
            'item_id' => $item_id
        ), 201);
    }

    private function update_menu($request)
    {
        $item_id = $request->get_param('item_id');
        $menu_id = $request->get_param('menu_id');

        // Update menu location
        if ($request->get_param('action') === 'set_location') {
            $location = $request->get_param('location');
            if (!$menu_id || !$location) {
                return new WP_REST_Response(array('error' => 'Menu ID and location are required'), 400);
            }
            $registered = get_registered_nav_menus();
            if (!is_string($location) || !isset($registered[$location])) {
                return new WP_REST_Response(array(
                    'error' => 'Unknown menu location. This theme has: ' . (empty($registered) ? 'no menu locations' : implode(', ', array_keys($registered)))
                ), 400);
            }
            $menu = wp_get_nav_menu_object((int) $menu_id);
            if (!$menu) {
                return new WP_REST_Response(array('error' => 'Menu not found'), 404);
            }
            $locations = get_nav_menu_locations();
            $locations[$location] = (int) $menu->term_id;
            set_theme_mod('nav_menu_locations', $locations);
            return new WP_REST_Response(array(
                'success' => true,
                'message' => 'Menu location updated'
            ), 200);
        }

        if (!$item_id || !$menu_id) {
            return new WP_REST_Response(array('error' => 'Item ID and menu ID are required'), 400);
        }

        $item_id = (int) $item_id;
        if (!is_nav_menu_item($item_id)) {
            return new WP_REST_Response(array('error' => 'Menu item not found'), 404);
        }

        // wp_update_nav_menu_item() fills omitted fields with defaults (for
        // example a blank URL), so start from the saved item the same way
        // core's REST menu-items controller does.
        $current = wp_setup_nav_menu_item(get_post($item_id));
        $item_data = array(
            'menu-item-object-id' => $current->object_id,
            'menu-item-object' => $current->object,
            'menu-item-parent-id' => $current->menu_item_parent,
            'menu-item-position' => $current->menu_order,
            'menu-item-type' => $current->type,
            'menu-item-title' => $current->title,
            'menu-item-url' => $current->url,
            'menu-item-description' => $current->description,
            'menu-item-attr-title' => $current->attr_title,
            'menu-item-target' => $current->target,
            'menu-item-classes' => implode(' ', (array) $current->classes),
            'menu-item-xfn' => $current->xfn,
            'menu-item-status' => $current->post_status,
        );

        if ($request->get_param('title')) {
            $item_data['menu-item-title'] = sanitize_text_field($request->get_param('title'));
        }
        if ($request->get_param('url')) {
            $item_data['menu-item-url'] = esc_url_raw($request->get_param('url'), array('http', 'https', 'tel', 'mailto'));
        }
        if ($request->get_param('order') !== null) {
            $item_data['menu-item-position'] = intval($request->get_param('order'));
        }

        $result = wp_update_nav_menu_item($menu_id, $item_id, wp_slash($item_data));

        if (is_wp_error($result)) {
            return new WP_REST_Response(array('error' => $result->get_error_message()), 400);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'Menu item updated successfully'
        ), 200);
    }

    private function delete_menu_item($request)
    {
        $item_id = $request->get_param('item_id');
        $menu_id = $request->get_param('menu_id');

        // Delete entire menu
        if ($request->get_param('action') === 'delete_menu') {
            if (!$menu_id) {
                return new WP_REST_Response(array('error' => 'Menu ID is required'), 400);
            }
            if ($request->get_param('confirm') !== 'DELETE_MENU') {
                return new WP_REST_Response(array('error' => 'Menu deletion requires confirm=DELETE_MENU'), 400);
            }
            $menu = wp_get_nav_menu_object((int) $menu_id);
            if (!$menu) {
                return new WP_REST_Response(array('error' => 'Menu not found'), 404);
            }
            $result = wp_delete_nav_menu($menu->term_id);
            if (is_wp_error($result)) {
                return new WP_REST_Response(array('error' => $result->get_error_message()), 400);
            }
            if (!$result) {
                return new WP_REST_Response(array('error' => 'Failed to delete menu'), 500);
            }
            return new WP_REST_Response(array(
                'success' => true,
                'message' => 'Menu deleted successfully'
            ), 200);
        }

        if (!$item_id) {
            return new WP_REST_Response(array('error' => 'Item ID is required'), 400);
        }

        // wp_delete_post() accepts any post ID, so confirm this is a menu item
        // before permanently deleting it.
        $item_id = (int) $item_id;
        if (!is_nav_menu_item($item_id)) {
            return new WP_REST_Response(array('error' => 'Menu item not found'), 404);
        }

        $result = wp_delete_post($item_id, true);

        if (!$result) {
            return new WP_REST_Response(array('error' => 'Failed to delete menu item'), 500);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'Menu item deleted successfully'
        ), 200);
    }

    /**
     * Navigation menus made in the Site Editor (block themes). They are
     * stored as wp_navigation posts and edited there, not through this API.
     */
    private function get_block_navigation_menus()
    {
        if (!post_type_exists('wp_navigation')) {
            return array();
        }

        $posts = get_posts(array(
            'post_type' => 'wp_navigation',
            'post_status' => array('publish', 'draft'),
            'numberposts' => 50,
            'orderby' => 'modified',
            'order' => 'DESC',
            'no_found_rows' => true,
        ));

        $result = array();
        foreach ($posts as $post) {
            $top_level = array_filter(parse_blocks($post->post_content), function ($block) {
                return !empty($block['blockName']);
            });
            $result[] = array(
                'id' => $post->ID,
                'name' => $post->post_title !== '' ? $post->post_title : '(no title)',
                'status' => $post->post_status,
                'count' => count($top_level),
                'modified' => $post->post_modified,
            );
        }
        return $result;
    }
}
