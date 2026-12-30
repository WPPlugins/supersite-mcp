<?php
if (!defined('ABSPATH')) { exit; }

class WPRC_Module_Media
{
    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/media', array(
            'methods'  => 'GET,POST,PUT,DELETE',
            'callback' => array($this, 'handle'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/manage-media',
            'endpoint' => WPRC_Core_API::endpoint('media'),
            'label' => 'Media Management',
            'description' => 'Upload, update, and delete media files',
            'methods' => array('GET', 'POST', 'PUT', 'DELETE'),
            'auth_required' => true,
            'auth_type' => 'bearer'
        ));
    }

    public function handle($request)
    {
        $method = $request->get_method();

        switch ($method) {
            case 'GET':
                $response = $this->get_media($request);
                break;
            case 'POST':
                $response = $this->upload_media($request);
                break;
            case 'PUT':
                $response = $this->update_media($request);
                break;
            case 'DELETE':
                $response = $this->delete_media($request);
                break;
            default:
                $response = new WP_REST_Response(array('error' => 'Method not allowed'), 405);
        }

        return $response;
    }

    private function get_media($request)
    {
        $per_page = $request->get_param('per_page') ? intval($request->get_param('per_page')) : 20;
        $per_page = min(100, max(1, $per_page));
        $page = $request->get_param('page') ? intval($request->get_param('page')) : 1;
        $page = max(1, $page);
        $id = $request->get_param('id');

        // Get single attachment by ID
        if ($id) {
            $attachment = get_post($id);
            if (!$attachment || $attachment->post_type !== 'attachment') {
                return new WP_REST_Response(array('error' => 'Media not found'), 404);
            }

            return new WP_REST_Response(array(
                'success' => true,
                'media' => array(
                    'id' => $attachment->ID,
                    'title' => $attachment->post_title,
                    'url' => wp_get_attachment_url($attachment->ID),
                    'mime_type' => $attachment->post_mime_type,
                    'date' => $attachment->post_date,
                    'alt' => get_post_meta($attachment->ID, '_wp_attachment_image_alt', true),
                    'sizes' => wp_get_attachment_metadata($attachment->ID)
                )
            ), 200);
        }

        // List all media
        $args = array(
            'post_type' => 'attachment',
            'post_status' => 'inherit',
            'posts_per_page' => $per_page,
            'paged' => $page,
            'orderby' => 'date',
            'order' => 'DESC'
        );

        $query = new WP_Query($args);
        $media_list = array();

        foreach ($query->posts as $attachment) {
            $media_list[] = array(
                'id' => $attachment->ID,
                'title' => $attachment->post_title,
                'url' => wp_get_attachment_url($attachment->ID),
                'mime_type' => $attachment->post_mime_type,
                'date' => $attachment->post_date
            );
        }

        return new WP_REST_Response(array(
            'success' => true,
            'media' => $media_list,
            'total' => $query->found_posts,
            'pages' => $query->max_num_pages,
            'current_page' => $page
        ), 200);
    }

    private function upload_media($request)
    {
        $file_content = $request->get_param('file');
        $name = $request->get_param('filename');
        $filename = is_string($name) ? sanitize_file_name($name) : '';

        if (!is_string($file_content) || !$file_content || !$filename) {
            return new WP_REST_Response(array('error' => 'File content and filename are required'), 400);
        }

        // An administrator's upload permissions and site MIME filters may
        // include code formats. They must never expand the remote allowlist.
        $types = array(
            'jpg|jpeg|jpe' => 'image/jpeg', 'png' => 'image/png', 'gif' => 'image/gif',
            'webp' => 'image/webp', 'avif' => 'image/avif', 'pdf' => 'application/pdf',
            'mp3|m4a' => 'audio/mpeg', 'wav' => 'audio/wav', 'ogg|oga' => 'audio/ogg',
            'mp4|m4v' => 'video/mp4', 'webm' => 'video/webm', 'mov' => 'video/quicktime',
        );
        $expected = wp_check_filetype($filename, $types);
        if (!$expected['type'] || preg_match('/\.(?:css|[cm]?js|html?|svg|php\d*|phtml|phar)\./i', $name)) {
            return new WP_REST_Response(array('error' => 'Upload a supported image, audio, video or PDF file.'), 415);
        }

        // Reject oversized input before decoding. Base64 is approximately 4/3
        // the original size; the decoded limit is enforced again below.
        if (strlen($file_content) > 13981016) {
            return new WP_REST_Response(array('error' => 'File exceeds the 10 MB upload limit'), 413);
        }

        require_once ABSPATH . 'wp-admin/includes/file.php';
        require_once ABSPATH . 'wp-admin/includes/media.php';
        require_once ABSPATH . 'wp-admin/includes/image.php';

        $decoded = base64_decode($file_content, true);
        if ($decoded === false || strlen($decoded) > 10485760) {
            return new WP_REST_Response(array('error' => 'Invalid base64 file content'), 400);
        }

        $temporary_file = wp_tempnam($filename);
        if (!$temporary_file || file_put_contents($temporary_file, $decoded) !== strlen($decoded)) {
            if ($temporary_file) {
                wp_delete_file($temporary_file);
            }
            return new WP_REST_Response(array('error' => 'Failed to save file'), 500);
        }

        $validated = wp_check_filetype_and_ext($temporary_file, $filename);
        if ($validated['ext'] !== $expected['ext'] || $validated['type'] !== $expected['type']
            || !$this->matches_media_type($temporary_file, $expected['type'])) {
            wp_delete_file($temporary_file);
            return new WP_REST_Response(array('error' => 'File type is not allowed or does not match its contents'), 415);
        }

        $file_array = array(
            'name' => $filename,
            'tmp_name' => $temporary_file,
        );
        $title = $request->get_param('title');
        $attach_id = media_handle_sideload(
            $file_array,
            0,
            $title !== null ? sanitize_text_field($title) : null
        );

        if (is_wp_error($attach_id)) {
            if (file_exists($temporary_file)) {
                wp_delete_file($temporary_file);
            }
            return new WP_REST_Response(array('error' => $attach_id->get_error_message()), 400);
        }

        // Set alt text if provided
        $alt = $request->get_param('alt');
        if ($alt) {
            update_post_meta($attach_id, '_wp_attachment_image_alt', wp_slash(sanitize_text_field($alt)));
        }

        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'Media uploaded successfully',
            'attachment_id' => $attach_id,
            'url' => wp_get_attachment_url($attach_id),
            'filename' => basename((string) get_attached_file($attach_id))
        ), 201);
    }

    private function matches_media_type($path, $type)
    {
        if (str_starts_with($type, 'image/')) {
            return wp_get_image_mime($path) === $type;
        }
        if (!class_exists('finfo')) {
            return false;
        }
        $actual = (new finfo(FILEINFO_MIME_TYPE))->file($path);
        // WordPress groups some related audio/video container types.
        $aliases = array(
            'audio/mpeg' => array('audio/mp4', 'audio/x-m4a'),
            'audio/wav' => array('audio/x-wav'),
            'audio/ogg' => array('application/ogg'),
            'video/webm' => array('audio/webm'),
        );
        return $actual === $type || in_array($actual, $aliases[$type] ?? array(), true);
    }

    private function delete_media($request)
    {
        $id = $request->get_param('id');

        if (!$id) {
            return new WP_REST_Response(array('error' => 'Media ID required'), 400);
        }

        $attachment = get_post($id);
        if (!$attachment || $attachment->post_type !== 'attachment') {
            return new WP_REST_Response(array('error' => 'Media not found'), 404);
        }

        $force = rest_sanitize_boolean($request->get_param('force'));
        if ($force && $request->get_param('confirm') !== 'PERMANENTLY_DELETE') {
            return new WP_REST_Response(array(
                'error' => 'Permanent deletion requires confirm=PERMANENTLY_DELETE'
            ), 400);
        }
        // wp_delete_attachment($id, false) deletes permanently unless media
        // Trash is enabled (MEDIA_TRASH is off by default), so never let a
        // non-forced request remove files.
        if (!$force && (!MEDIA_TRASH || !EMPTY_TRASH_DAYS || $attachment->post_status === 'trash')) {
            return new WP_REST_Response(array(
                'error' => 'This site has no media Trash (or the item is already trashed), so deleting would be permanent. Send force=true&confirm=PERMANENTLY_DELETE to delete permanently.',
                'code' => 'wprc_media_trash_unavailable'
            ), 409);
        }
        $result = $force ? wp_delete_attachment($id, true) : wp_trash_post($id);

        if (!$result) {
            return new WP_REST_Response(array('error' => 'Failed to delete media'), 500);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'message' => $force ? 'Media permanently deleted' : 'Media moved to Trash',
            'id' => $id
        ), 200);
    }

    private function update_media($request)
    {
        $id = $request->get_param('id');

        if (!$id) {
            return new WP_REST_Response(array('error' => 'Media ID required'), 400);
        }

        $attachment = get_post($id);
        if (!$attachment || $attachment->post_type !== 'attachment') {
            return new WP_REST_Response(array('error' => 'Media not found'), 404);
        }

        // Prepare update data
        $update_data = array('ID' => $id);
        $updated_fields = array();

        // Update title
        $title = $request->get_param('title');
        if ($title !== null) {
            $update_data['post_title'] = sanitize_text_field($title);
            $updated_fields[] = 'title';
        }

        // Update caption (excerpt)
        $caption = $request->get_param('caption');
        if ($caption !== null) {
            $update_data['post_excerpt'] = sanitize_textarea_field($caption);
            $updated_fields[] = 'caption';
        }

        // Update description (content)
        $description = $request->get_param('description');
        if ($description !== null) {
            require_once __DIR__ . '/mod-content.php';
            $update_data['post_content'] = WPRC_Module_Content::checked_markup($description);
            if ($update_data['post_content'] === null) {
                return new WP_REST_Response(array('error' => 'Media descriptions cannot include custom code.'), 400);
            }
            $updated_fields[] = 'description';
        }

        // Update the attachment post if we have changes
        if (count($update_data) > 1) {
            // wp_update_post() unslashes its input.
            $result = wp_update_post(wp_slash($update_data), true);
            if (is_wp_error($result)) {
                return new WP_REST_Response(array('error' => $result->get_error_message()), 500);
            }
        }

        // Update alt text (stored as post meta)
        $alt = $request->get_param('alt');
        if ($alt !== null) {
            update_post_meta($id, '_wp_attachment_image_alt', wp_slash(sanitize_text_field($alt)));
            $updated_fields[] = 'alt';
        }

        // Get updated attachment
        $updated_attachment = get_post($id);

        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'Media updated successfully',
            'updated_fields' => $updated_fields,
            'media' => array(
                'id' => $updated_attachment->ID,
                'title' => $updated_attachment->post_title,
                'caption' => $updated_attachment->post_excerpt,
                'description' => $updated_attachment->post_content,
                'alt' => get_post_meta($id, '_wp_attachment_image_alt', true),
                'url' => wp_get_attachment_url($id),
                'mime_type' => $updated_attachment->post_mime_type,
                'date' => $updated_attachment->post_date
            )
        ), 200);
    }
}
