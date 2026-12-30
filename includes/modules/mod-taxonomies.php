<?php
if (!defined('ABSPATH')) { exit; }

class WPRC_Module_Taxonomies
{
    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/taxonomies', array(
            'methods'  => 'GET,POST,PUT,DELETE',
            'callback' => array($this, 'handle'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/manage-taxonomies',
            'endpoint' => WPRC_Core_API::endpoint('taxonomies'),
            'label' => 'Taxonomy Management',
            'description' => 'Manage categories, tags, and custom taxonomies',
            'methods' => array('GET', 'POST', 'PUT', 'DELETE'),
            'auth_required' => true,
            'auth_type' => 'bearer'
        ));
    }

    public function handle($request)
    {
        $method = $request->get_method();

        $taxonomy = $request->get_param('taxonomy');
        if ($taxonomy !== null && $taxonomy !== '' && (!is_string($taxonomy) || !isset($this->public_taxonomies()[$taxonomy]))) {
            return new WP_REST_Response(array('error' => 'Unknown or private taxonomy'), 400);
        }

        switch ($method) {
            case 'GET':
                $response = $this->get_taxonomies($request);
                break;
            case 'POST':
                $response = $this->create_term($request);
                break;
            case 'PUT':
                $response = $this->update_term($request);
                break;
            case 'DELETE':
                $response = $this->delete_term($request);
                break;
            default:
                $response = new WP_REST_Response(array('error' => 'Method not allowed'), 405);
        }

        return $response;
    }

    private function public_taxonomies()
    {
        $taxonomies = get_taxonomies(array('public' => true), 'objects');
        unset($taxonomies['nav_menu']);
        return $taxonomies;
    }

    private function get_taxonomies($request)
    {
        $taxonomy = $request->get_param('taxonomy'); // 'category', 'post_tag', or custom
        $term_id = $request->get_param('id');

        // If no taxonomy specified, list all taxonomies
        if (!$taxonomy) {
            $taxonomies = $this->public_taxonomies();
            $result = array();
            foreach ($taxonomies as $tax) {
                $result[] = array(
                    'name' => $tax->name,
                    'label' => $tax->label,
                    'hierarchical' => $tax->hierarchical,
                    'count' => wp_count_terms(array('taxonomy' => $tax->name))
                );
            }
            return new WP_REST_Response(array('success' => true, 'taxonomies' => $result), 200);
        }

        // Get specific term
        if ($term_id) {
            $term = get_term($term_id, $taxonomy);
            if (!$term || is_wp_error($term)) {
                return new WP_REST_Response(array('error' => 'Term not found'), 404);
            }
            return new WP_REST_Response(array(
                'success' => true,
                'term' => array(
                    'id' => $term->term_id,
                    'name' => $term->name,
                    'slug' => $term->slug,
                    'description' => $term->description,
                    'count' => $term->count,
                    'parent' => $term->parent
                )
            ), 200);
        }

        // Get all terms for taxonomy
        $per_page = min(200, max(1, (int) ($request->get_param('per_page') ?: 50)));
        $page = max(1, (int) ($request->get_param('page') ?: 1));
        $offset = ($page - 1) * $per_page;

        $terms = get_terms(array(
            'taxonomy' => $taxonomy,
            'hide_empty' => false,
            'number' => $per_page,
            'offset' => $offset
        ));

        if (is_wp_error($terms)) {
            return new WP_REST_Response(array('error' => $terms->get_error_message()), 400);
        }

        $result = array();
        foreach ($terms as $term) {
            $result[] = array(
                'id' => $term->term_id,
                'name' => $term->name,
                'slug' => $term->slug,
                'description' => $term->description,
                'count' => $term->count,
                'parent' => $term->parent
            );
        }

        $total = wp_count_terms(array('taxonomy' => $taxonomy, 'hide_empty' => false));

        return new WP_REST_Response(array(
            'success' => true,
            'terms' => $result,
            'total' => $total,
            'pages' => ceil($total / $per_page),
            'current_page' => $page
        ), 200);
    }

    private function create_term($request)
    {
        $taxonomy = $request->get_param('taxonomy');
        $name = $request->get_param('name');

        if (!$taxonomy || !$name) {
            return new WP_REST_Response(array('error' => 'Taxonomy and name are required'), 400);
        }

        $args = array();
        if ($request->get_param('slug')) {
            $args['slug'] = sanitize_title($request->get_param('slug'));
        }
        if ($request->get_param('description')) {
            $args['description'] = sanitize_textarea_field($request->get_param('description'));
        }
        if ($request->get_param('parent')) {
            $args['parent'] = intval($request->get_param('parent'));
        }

        // wp_insert_term() and wp_update_term() unslash their input.
        $result = wp_insert_term(wp_slash(sanitize_text_field($name)), $taxonomy, wp_slash($args));

        if (is_wp_error($result)) {
            return new WP_REST_Response(array('error' => $result->get_error_message()), 400);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'Term created successfully',
            'term_id' => $result['term_id']
        ), 201);
    }

    private function update_term($request)
    {
        $term_id = $request->get_param('id');
        $taxonomy = $request->get_param('taxonomy');

        if (!$term_id || !$taxonomy) {
            return new WP_REST_Response(array('error' => 'Term ID and taxonomy are required'), 400);
        }

        $args = array();
        if ($request->get_param('name')) {
            $args['name'] = sanitize_text_field($request->get_param('name'));
        }
        if ($request->get_param('slug')) {
            $args['slug'] = sanitize_title($request->get_param('slug'));
        }
        if ($request->get_param('description')) {
            $args['description'] = sanitize_textarea_field($request->get_param('description'));
        }
        if ($request->get_param('parent') !== null) {
            $args['parent'] = intval($request->get_param('parent'));
        }

        $result = wp_update_term($term_id, $taxonomy, wp_slash($args));

        if (is_wp_error($result)) {
            return new WP_REST_Response(array('error' => $result->get_error_message()), 400);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'Term updated successfully'
        ), 200);
    }

    private function delete_term($request)
    {
        $term_id = (int) $request->get_param('id');
        $taxonomy = $request->get_param('taxonomy');

        if (!$term_id || !$taxonomy) {
            return new WP_REST_Response(array('error' => 'Term ID and taxonomy are required'), 400);
        }

        if ($request->get_param('confirm') !== 'DELETE_TERM') {
            return new WP_REST_Response(array('error' => 'Term deletion requires confirm=DELETE_TERM'), 400);
        }

        if (!is_string($taxonomy) || !taxonomy_exists($taxonomy)) {
            return new WP_REST_Response(array('error' => 'Unknown taxonomy'), 400);
        }

        $result = wp_delete_term($term_id, $taxonomy);

        if (is_wp_error($result)) {
            return new WP_REST_Response(array('error' => $result->get_error_message()), 400);
        }

        if ($result === false) {
            return new WP_REST_Response(array('error' => 'Term not found'), 404);
        }

        // wp_delete_term() returns 0 when asked to delete the taxonomy's
        // default term, which WordPress never deletes.
        if ($result === 0) {
            return new WP_REST_Response(array(
                'error' => 'WordPress does not delete the default term. For categories, choose a different default category under Settings > Writing first.'
            ), 409);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'Term deleted successfully'
        ), 200);
    }
}
