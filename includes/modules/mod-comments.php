<?php
if (!defined('ABSPATH')) { exit; }

class WPRC_Module_Comments
{
    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/comments', array(
            'methods'  => 'GET,POST,PUT,DELETE',
            'callback' => array($this, 'handle'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/manage-comments',
            'endpoint' => WPRC_Core_API::endpoint('comments'),
            'label' => 'Comment Management',
            'description' => 'Manage comments across your site',
            'methods' => array('GET', 'POST', 'PUT', 'DELETE'),
            'auth_required' => true,
            'auth_type' => 'bearer'
        ));
    }

    public function handle($request)
    {
        $method = $request->get_method();
        $status = $request->get_param('status');
        if (in_array($method, array('POST', 'PUT'), true) && $status !== null
            && !in_array($status, array(0, 1, '0', '1', 'spam', 'trash'), true)) {
            return new WP_REST_Response(array('error' => 'Invalid comment status.'), 400);
        }

        switch ($method) {
            case 'GET':
                $response = $this->get_comments($request);
                break;
            case 'POST':
                $response = $this->create_comment($request);
                break;
            case 'PUT':
                $response = $this->update_comment($request);
                break;
            case 'DELETE':
                $response = $this->delete_comment($request);
                break;
            default:
                $response = new WP_REST_Response(array('error' => 'Method not allowed'), 405);
        }

        return $response;
    }

    private function get_comments($request)
    {
        $comment_id = $request->get_param('id');
        $post_id = $request->get_param('post_id');
        $status = $request->get_param('status') ?: 'approve';
        $per_page = min(100, max(1, (int) ($request->get_param('per_page') ?: 20)));
        $page = max(1, (int) ($request->get_param('page') ?: 1));

        // Get single comment
        if ($comment_id) {
            $comment = get_comment($comment_id);
            if (!$comment) {
                return new WP_REST_Response(array('error' => 'Comment not found'), 404);
            }
            return new WP_REST_Response(array(
                'success' => true,
                'comment' => array(
                    'id' => $comment->comment_ID,
                    'post_id' => $comment->comment_post_ID,
                    'author' => $comment->comment_author,
                    'author_email' => $comment->comment_author_email,
                    'content' => $comment->comment_content,
                    'date' => $comment->comment_date,
                    'status' => $comment->comment_approved,
                    'parent' => $comment->comment_parent
                )
            ), 200);
        }

        // Get comments list
        $args = array(
            'number' => $per_page,
            'offset' => ($page - 1) * $per_page,
            'status' => $status
        );

        if ($post_id) {
            $args['post_id'] = $post_id;
        }

        $comments = get_comments($args);
        $result = array();

        foreach ($comments as $comment) {
            $result[] = array(
                'id' => $comment->comment_ID,
                'post_id' => $comment->comment_post_ID,
                'author' => $comment->comment_author,
                'author_email' => $comment->comment_author_email,
                'content' => wp_trim_words($comment->comment_content, 20),
                'date' => $comment->comment_date,
                'status' => $comment->comment_approved
            );
        }

        // Get total count
        $count_args = array('status' => $status);
        if ($post_id) {
            $count_args['post_id'] = $post_id;
        }
        $total = get_comments(array_merge($count_args, array('count' => true)));

        return new WP_REST_Response(array(
            'success' => true,
            'comments' => $result,
            'total' => $total,
            'pages' => ceil($total / $per_page),
            'current_page' => $page
        ), 200);
    }

    private function create_comment($request)
    {
        $post_id = $request->get_param('post_id');
        $content = $request->get_param('content');

        if (!$post_id || !$content) {
            return new WP_REST_Response(array('error' => 'Post ID and content are required'), 400);
        }

        require_once __DIR__ . '/mod-content.php';
        $content = WPRC_Module_Content::checked_markup($content);
        if ($content === null || trim($content) === '') {
            return new WP_REST_Response(array('error' => 'Provide a comment without custom code.'), 400);
        }
        $comment_data = array(
            'comment_post_ID' => intval($post_id),
            'comment_content' => $content,
            'comment_author' => sanitize_text_field($request->get_param('author') ?: 'Admin'),
            'comment_author_email' => sanitize_email($request->get_param('author_email') ?: ''),
            'comment_approved' => $request->get_param('status') ?? 1
        );

        if ($request->get_param('parent')) {
            $comment_data['comment_parent'] = intval($request->get_param('parent'));
        }

        // wp_insert_comment() unslashes its input.
        $comment_id = wp_insert_comment(wp_slash($comment_data));

        if (!$comment_id) {
            return new WP_REST_Response(array('error' => 'Failed to create comment'), 500);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'Comment created successfully',
            'comment_id' => $comment_id
        ), 201);
    }

    private function update_comment($request)
    {
        $comment_id = $request->get_param('id');

        if (!$comment_id) {
            return new WP_REST_Response(array('error' => 'Comment ID is required'), 400);
        }

        $comment = get_comment($comment_id);
        if (!$comment) {
            return new WP_REST_Response(array('error' => 'Comment not found'), 404);
        }

        $update_data = array('comment_ID' => $comment_id);

        if ($request->get_param('content')) {
            require_once __DIR__ . '/mod-content.php';
            $update_data['comment_content'] = WPRC_Module_Content::checked_markup($request->get_param('content'));
            if ($update_data['comment_content'] === null) {
                return new WP_REST_Response(array('error' => 'Comments cannot include custom code.'), 400);
            }
        }
        if ($request->get_param('status') !== null) {
            $update_data['comment_approved'] = $request->get_param('status');
        }
        if ($request->get_param('author')) {
            $update_data['comment_author'] = sanitize_text_field($request->get_param('author'));
        }

        // wp_update_comment() unslashes its input and returns 0 when the
        // comment already matches, which is not a failure.
        $result = wp_update_comment(wp_slash($update_data), true);

        if ($result === false || is_wp_error($result)) {
            return new WP_REST_Response(array(
                'error' => is_wp_error($result) ? $result->get_error_message() : 'Failed to update comment'
            ), 500);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'changed' => $result > 0,
            'message' => $result > 0 ? 'Comment updated successfully' : 'Comment already up to date'
        ), 200);
    }

    private function delete_comment($request)
    {
        $comment_id = $request->get_param('id');
        $force = rest_sanitize_boolean($request->get_param('force'));

        if (!$comment_id) {
            return new WP_REST_Response(array('error' => 'Comment ID is required'), 400);
        }
        if ($force && $request->get_param('confirm') !== 'PERMANENTLY_DELETE') {
            return new WP_REST_Response(array('error' => 'Permanent deletion requires confirm=PERMANENTLY_DELETE'), 400);
        }

        $comment = get_comment($comment_id);
        if (!$comment) {
            return new WP_REST_Response(array('error' => 'Comment not found'), 404);
        }
        // wp_delete_comment($id, false) deletes permanently for spam or
        // trashed comments and when Trash is disabled.
        if (!$force && (!EMPTY_TRASH_DAYS || in_array(wp_get_comment_status($comment), array('trash', 'spam'), true))) {
            return new WP_REST_Response(array(
                'error' => 'This comment cannot be moved to Trash (Trash is disabled, or it is spam or already trashed). Permanent deletion requires force=true&confirm=PERMANENTLY_DELETE',
                'code' => 'wprc_comment_trash_unavailable'
            ), 409);
        }

        $result = $force ? wp_delete_comment($comment_id, true) : wp_trash_comment($comment_id);

        if (!$result) {
            return new WP_REST_Response(array('error' => 'Failed to delete comment'), 500);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'message' => $force ? 'Comment permanently deleted' : 'Comment trashed'
        ), 200);
    }
}
