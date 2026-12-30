<?php
if (!defined('ABSPATH')) {
    exit;
}

class WPRC_Module_Content
{
    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/posts', array(
            'methods' => 'GET,POST,PUT,DELETE',
            'callback' => array($this, 'handle'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(
            array(
                'id' => 'wp-remote-control/manage-content',
                'endpoint' => WPRC_Core_API::endpoint('posts'),
                'label' => 'Content Management',
                'description' => 'Create, read, update, and delete posts and pages',
                'methods' => array('GET', 'POST', 'PUT', 'DELETE'),
                'auth_required' => true,
                'auth_type' => 'bearer'
            )
        );
    }

    public function handle($request)
    {
        $method = $request->get_method();
        switch ($method) {
            case 'GET':
                return $this->get_posts($request);
            case 'POST':
                return $this->create_post($request);
            case 'PUT':
                return $this->update_post($request);
            case 'DELETE':
                return $this->delete_post($request);
            default:
                return new WP_REST_Response(array('error' => 'Method not allowed'), 405);
        }
    }

    private function get_posts($request)
    {
        $action = $request->get_param('action') ?: 'list';
        switch ($action) {
            case 'list':
                // Each row carries full post content, so keep pages bounded.
                $per_page = min(100, max(1, (int) ($request->get_param('per_page') ?: 20)));
                $paged = max(1, (int) ($request->get_param('paged') ?: 1));
                $post_type = $request->get_param('post_type') ?: 'post';
                if ($post_type !== 'any' && !$this->is_allowed_post_type($post_type))
                    return $this->unknown_post_type_response(true);
                $status = $request->get_param('status') ?: 'any';
                if ($status !== 'any' && !(is_string($status) && in_array($status, get_post_stati(), true)))
                    return new WP_REST_Response(array('error' => 'Unknown status. Use any, or one of: ' . implode(', ', get_post_stati())), 400);
                // WP_Query's own "any" type also returns media and menu
                // items, so list the allowed types instead.
                $args = array(
                    'post_type' => $post_type === 'any' ? $this->allowed_post_types() : $post_type,
                    'posts_per_page' => $per_page,
                    'paged' => $paged,
                    'post_status' => $status,
                );
                $query = new WP_Query($args);
                $posts = array();
                foreach ($query->posts as $post) {
                    $posts[] = array(
                        'id' => $post->ID,
                        'title' => $post->post_title,
                        'content' => $post->post_content,
                        'status' => $post->post_status,
                        'type' => $post->post_type,
                        'author' => $post->post_author,
                        'date' => $post->post_date,
                        'modified' => $post->post_modified,
                        'url' => get_permalink($post->ID)
                    );
                }
                return new WP_REST_Response(array('success' => true, 'posts' => $posts, 'total' => $query->found_posts, 'pages' => $query->max_num_pages), 200);
            case 'count':
                $post_type = $request->get_param('post_type') ?: 'post';
                if (!$this->is_allowed_post_type($post_type))
                    return $this->unknown_post_type_response(false);
                return new WP_REST_Response(array('success' => true, 'post_type' => $post_type, 'counts' => wp_count_posts($post_type)), 200);
            case 'get':
                $post_id = (int) $request->get_param('id');
                $post = $post_id > 0 ? get_post($post_id) : null;
                if (!$post || !$this->is_allowed_post_type($post->post_type))
                    return new WP_REST_Response(array('error' => 'Post not found'), 404);
                return new WP_REST_Response(array(
                    'success' => true,
                    'post' => array(
                        'id' => $post->ID,
                        'title' => $post->post_title,
                        'content' => $post->post_content,
                        'status' => $post->post_status,
                        'type' => $post->post_type,
                        'author' => $post->post_author,
                        'date' => $post->post_date,
                        'modified' => $post->post_modified,
                        'url' => get_permalink($post->ID)
                    )
                ), 200);
            default:
                return new WP_REST_Response(array('error' => 'Unknown action. Use list, count, or get.'), 400);
        }
    }

    /**
     * Restrict remote edits to public content types. Private plugin records
     * can hold executable snippets or other settings despite having an editor.
     */
    private function allowed_post_types()
    {
        $types = array();
        foreach (get_post_types(array('show_ui' => true, 'public' => true)) as $type) {
            if (!in_array($type, array('attachment', 'nav_menu_item', 'wp_navigation'), true)) {
                $types[] = $type;
            }
        }
        return $types;
    }

    private function is_allowed_post_type($type)
    {
        return is_string($type) && in_array($type, $this->allowed_post_types(), true);
    }

    private function unknown_post_type_response($allow_any)
    {
        return new WP_REST_Response(array(
            'error' => 'Unknown post type. Use ' . ($allow_any ? 'any, or ' : '') . 'one of: ' . implode(', ', $this->allowed_post_types())
        ), 400);
    }

    /**
     * Statuses a post can be given here. Trash goes through DELETE, and
     * WordPress-internal statuses such as auto-draft are not offered.
     */
    private function is_allowed_write_status($status)
    {
        return is_string($status) && in_array($status, array('publish', 'future', 'draft', 'pending', 'private'), true);
    }

    // KSES permits native block comments. Check their parsed attributes too,
    // including nested custom CSS in WordPress 7.2 style states.
    public static function checked_markup($content)
    {
        if (!is_string($content) || preg_match('/<\?|<\s*\/?\s*(?:script|style)\b/i', $content)) {
            return null;
        }
        $html = wp_kses_post($content);
        if (has_blocks($html)) {
            $blocks = parse_blocks($html);
            $code = false;
            array_walk_recursive($blocks, static function ($value, $key) use (&$code) {
                if (is_string($key) && in_array(strtolower($key), array('css', 'customcss', 'js', 'javascript', 'php'), true)) {
                    $code = true;
                }
            });
            if ($code) {
                return null;
            }
        }
        return $html;
    }

    private function create_post($request)
    {
        $title = $request->get_param('title');
        $content = $request->get_param('content');
        $status = $request->get_param('status') ?: 'draft';
        $post_type = $request->get_param('post_type') ?: 'post';
        if (!is_string($title) || !is_string($content) || !$title || !$content)
            return new WP_REST_Response(array('error' => 'Title and content required'), 400);
        if (!$this->is_allowed_post_type($post_type))
            return $this->unknown_post_type_response(false);
        if (!$this->is_allowed_write_status($status))
            return new WP_REST_Response(array('error' => 'Unknown status. Use publish, future, draft, pending or private'), 400);
        $content = self::checked_markup($content);
        if ($content === null || trim($content) === '') {
            return new WP_REST_Response(array('error' => 'Provide valid post content without custom code.'), 400);
        }
        // wp_insert_post() unslashes its input, so slash it first or block
        // JSON escapes such as & lose their backslashes.
        $post_data = wp_slash(array(
            'post_author' => $request->get_route() ? (int) get_option('wp_remote_control_key_owner') : get_current_user_id(),
            'post_title' => sanitize_text_field($title),
            'post_content' => $content,
            'post_status' => $status,
            'post_type' => $post_type
        ));
        $post_id = wp_insert_post($post_data, true);
        if (is_wp_error($post_id))
            return new WP_REST_Response(array('error' => $post_id->get_error_message()), 500);
        return new WP_REST_Response(array('success' => true, 'message' => 'Post created successfully', 'post_id' => $post_id), 201);
    }

    private function update_post($request)
    {
        $post_id = (int) $request->get_param('id');
        if (!$post_id)
            return new WP_REST_Response(array('error' => 'Post ID required'), 400);
        $post = get_post($post_id);
        if (!$post || !$this->is_allowed_post_type($post->post_type))
            return new WP_REST_Response(array('error' => 'Post not found'), 404);
        $update_data = array('ID' => $post_id);
        $title = $request->get_param('title');
        $content = $request->get_param('content');
        $status = $request->get_param('status');
        if (($title !== null && !is_string($title)) || ($content !== null && !is_string($content)))
            return new WP_REST_Response(array('error' => 'Title and content must be strings'), 400);
        if ($title !== null)
            $update_data['post_title'] = sanitize_text_field($title);
        if ($content !== null) {
            $update_data['post_content'] = self::checked_markup($content);
            if ($update_data['post_content'] === null) {
                return new WP_REST_Response(array('error' => 'Post content cannot include custom code.'), 400);
            }
        }
        if ($status !== null) {
            if (!$this->is_allowed_write_status($status))
                return new WP_REST_Response(array('error' => 'Unknown status. Use publish, future, draft, pending or private (use DELETE to move a post to Trash)'), 400);
            $update_data['post_status'] = $status;
        }
        $update_data = wp_slash($update_data);
        $result = wp_update_post($update_data, true);
        if (is_wp_error($result))
            return new WP_REST_Response(array('error' => $result->get_error_message()), 500);
        return new WP_REST_Response(array('success' => true, 'message' => 'Post updated successfully'), 200);
    }

    private function delete_post($request)
    {
        $post_id = (int) $request->get_param('id');
        $force = rest_sanitize_boolean($request->get_param('force'));
        if (!$post_id)
            return new WP_REST_Response(array('error' => 'Post ID required'), 400);
        if ($force && $request->get_param('confirm') !== 'PERMANENTLY_DELETE')
            return new WP_REST_Response(array('error' => 'Permanent deletion requires confirm=PERMANENTLY_DELETE'), 400);
        $post = get_post($post_id);
        if (!$post || !$this->is_allowed_post_type($post->post_type))
            return new WP_REST_Response(array('error' => 'Post not found'), 404);
        // wp_delete_post($id, false) deletes permanently for custom post
        // types, already-trashed posts, and sites with Trash disabled.
        if (!$force && (!EMPTY_TRASH_DAYS || $post->post_status === 'trash'))
            return new WP_REST_Response(array(
                'error' => 'This post cannot be moved to Trash (Trash is disabled or the post is already trashed). Permanent deletion requires force=true&confirm=PERMANENTLY_DELETE'
            ), 409);
        $result = $force ? wp_delete_post($post_id, true) : wp_trash_post($post_id);
        if (!$result)
            return new WP_REST_Response(array('error' => 'Failed to delete post'), 500);
        return new WP_REST_Response(array('success' => true, 'message' => $force ? 'Post permanently deleted' : 'Post moved to Trash'), 200);
    }
}
