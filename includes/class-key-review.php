<?php
defined('ABSPATH') || exit;

/**
 * Optional legacy integrations. A reviewer approves a precise request and the
 * caller retries it once. No bearer token, password or upload is queued.
 */
final class WPRC_Key_Review
{
    private const PREFIX = 'wp_remote_control_review_';
    private const OWNER = 'wp_remote_control_key_owner';
    private const BINDING = 'wp_remote_control_key_binding';
    private const EXPIRES = 'wp_remote_control_key_expires';
    private const TTL = 600;

    public static function hooks()
    {
        add_action('admin_post_wprc_key_decision', [self::class, 'decide']);
        add_action('admin_post_wprc_stop_remote', [self::class, 'stop_remote']);
        add_action('admin_post_wprc_key_bind', [self::class, 'bind']);
        add_action('wprc_expire_key_reviews', [self::class, 'expire']);
        foreach (['api_key', 'modules', 'write_enabled', 'write_modules', 'key_owner'] as $field) {
            foreach (['add', 'update', 'delete'] as $operation) {
                add_action($operation . '_option_wp_remote_control_' . $field, [self::class, 'clear'], 10, 0);
            }
        }
        add_action('delete_option_wp_remote_control_api_key', [self::class, 'unbind'], 10, 0);
        add_action('add_option_wp_remote_control_api_key', [self::class, 'assign_on_save'], 10, 0);
        add_action('update_option_wp_remote_control_api_key', [self::class, 'assign_on_save'], 10, 0);
        add_action('delete_user', [self::class, 'forget_user']);
        add_action('wp_set_password', static function ($password, $user_id) { self::forget_user($user_id); }, 10, 2);
        add_action('profile_update', static function ($id, $old) {
            $user = get_userdata($id);
            if (!$user || $old->user_pass !== $user->user_pass) {
                self::forget_user($id);
            }
        }, 10, 2);
        add_action('after_password_reset', static function ($user) { self::forget_user($user->ID); });
        add_action('set_user_role', [self::class, 'forget_user']);
        add_action('remove_user_role', [self::class, 'forget_user']);
    }

    public static function forget_user($id)
    {
        if ((int) $id === (int) get_option(self::OWNER)) {
            self::unbind();
        }
    }

    public static function unbind()
    {
        delete_option(self::BINDING);
        delete_option(self::EXPIRES);
        delete_option(self::OWNER);
        self::clear();
    }

    public static function assigned()
    {
        $owner = (int) get_option(self::OWNER);
        $saved = get_option(self::BINDING);
        return (int) get_option(self::EXPIRES) > time() && is_string($saved) && self::key() !== '' && self::admin($owner)
            && hash_equals(self::binding($owner), $saved);
    }

    private static function assign()
    {
        $owner = get_current_user_id();
        self::clear();
        update_option(self::OWNER, $owner, false);
        update_option(self::EXPIRES, time() + 90 * DAY_IN_SECONDS, false);
        update_option(self::BINDING, self::binding($owner), false);
        $ok = self::assigned() && (int) get_option(self::OWNER) === $owner;
        if ($ok) {
            WPRC_Security_Events::record('API key assigned', '', ['owner'=>$owner]);
        }
        return $ok;
    }

    private static function admin($id)
    {
        $u = $id ? get_userdata($id) : false;
        return $u && in_array('administrator', $u->roles, true) && user_can($u, 'manage_options');
    }

    public static function assign_on_save()
    {
        if (defined('WP_REMOTE_CONTROL_API_KEY')) {
            return;
        }
        self::unbind();
        if (get_option('wp_remote_control_api_key') && self::admin(get_current_user_id())) {
            self::assign();
        }
    }

    private static function post_only()
    {
        if (sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'] ?? '')) !== 'POST'
            || !current_user_can('manage_options') || !self::admin(get_current_user_id())) {
            wp_die('This action requires a signed-in administrator.', '', ['response'=>403]);
        }
    }

    public static function stop_remote()
    {
        self::post_only();
        check_admin_referer('wprc_stop_remote');
        self::unbind();
        $ok = WPRC_AI::deactivate() && !get_option(self::OWNER) && !get_option(self::BINDING);
        WPRC_Security_Events::record($ok ? 'Remote access stopped' : 'Remote shutdown incomplete', '', ['owner'=>get_current_user_id()]);
        if (!$ok) {
            wp_die('Could not confirm shutdown. Deactivate SuperSite MCP and check database access.', '', ['response'=>503]);
        }
        wp_safe_redirect(self::url(), 303);
        exit;
    }

    public static function bind()
    {
        self::post_only();
        check_admin_referer('wprc_key_bind');
        if (self::assigned() || !self::key()) {
            wp_die('This key is unavailable or already assigned.', '', ['response'=>409]);
        }
        if (!self::assign()) {
            wp_die('Could not assign this key. Check your settings and try again.', '', ['response'=>503]);
        }
        wp_safe_redirect(self::url(), 303);
        exit;
    }

    private static function key()
    {
        return (string) (defined('WP_REMOTE_CONTROL_API_KEY') ? WP_REMOTE_CONTROL_API_KEY : get_option('wp_remote_control_api_key', ''));
    }

    private static function binding($owner)
    {
        $user = get_userdata($owner);
        return hash_hmac('sha256', serialize([$owner, $user->user_login, $user->user_pass, home_url(), defined('WP_REMOTE_CONTROL_API_KEY'), (int) get_option(self::EXPIRES), self::key()]), wp_salt('auth'));
    }

    /** Fail closed for an unassigned, deleted or demoted owner. */
    public static function allowed($request, $slug)
    {
        $id = (int) get_option(self::OWNER);
        if (!self::assigned()) {
            return false;
        }
        $method = $request->get_method();
        $target = (int) $request->get_param('id');
        $read = $method === 'GET';
        switch ($slug) {
            case 'content':
                if ($method === 'POST' || ($read && $request->get_param('action') !== 'get')) {
                    $target = 0;
                }
                $type = $target ? get_post_type($target) : ($request->get_param('post_type') ?: 'post');
                if ($type === 'any' && $read) {
                    foreach (get_post_types(['public'=>true, 'show_ui'=>true], 'objects') as $obj) {
                        if (!user_can($id, $obj->cap->edit_others_posts) || !user_can($id, $obj->cap->read_private_posts)) {
                            return false;
                        }
                    }
                    return true;
                }
                $obj = is_string($type) ? get_post_type_object($type) : null;
                if (!$obj) {
                    return false;
                }
                if ($read) {
                    return user_can($id, $obj->cap->read_private_posts) && user_can($id, $obj->cap->edit_others_posts)
                        && (!$target || user_can($id, 'read_post', $target));
                }
                if ($method === 'DELETE') {
                    return $target && user_can($id, 'delete_post', $target);
                }
                return ($method === 'POST' ? user_can($id, $obj->cap->create_posts) : ($target && user_can($id, 'edit_post', $target)))
                    && (!in_array($request->get_param('status'), ['publish','future','private'], true) || user_can($id, $obj->cap->publish_posts));
            case 'users':
                if ($read) {
                    return user_can($id, 'list_users');
                }
                if ($method === 'DELETE') {
                    return $target && $target !== $id && user_can($id, 'delete_user', $target);
                }
                if ($method === 'POST') {
                    return user_can($id, 'create_users') && user_can($id, 'promote_users');
                }
                return $target && user_can($id, 'edit_user', $target)
                    && (!$request->has_param('role') || ($target !== $id && user_can($id, 'promote_user', $target)));
            case 'plugins':
                $plugin = $request->get_param('plugin');
                return user_can($id, 'activate_plugins') && ($read || (is_string($plugin) && $plugin !== ''
                    && user_can($id, $method === 'POST' ? 'activate_plugin' : 'deactivate_plugin', $plugin)
                    && ($method !== 'DELETE' || $request->get_param('action') !== 'delete' || user_can($id, 'delete_plugins'))));
            case 'themes':
                return user_can($id, $method === 'DELETE' ? 'delete_themes' : 'switch_themes');
            case 'updates':
                $type = $request->get_param('type');
                if ($read) {
                    return user_can($id, 'update_plugins') && user_can($id, 'update_themes') && user_can($id, 'update_core');
                }
                return in_array($type, ['plugins','themes','core'], true) && user_can($id, 'update_' . $type);
            case 'media':
                return user_can($id, 'upload_files') && ($read || $method === 'POST'
                    || ($target && user_can($id, $method === 'DELETE' ? 'delete_post' : 'edit_post', $target)));
            case 'menus':
                return user_can($id, 'edit_theme_options');
            case 'comments':
                return user_can($id, 'moderate_comments') && ($read || ($method === 'POST'
                    ? user_can($id, 'edit_post', (int)$request->get_param('post_id'))
                    : ($target && user_can($id, 'edit_comment', $target))));
            case 'taxonomies':
                $name = $request->get_param('taxonomy');
                $tax = is_string($name) ? get_taxonomy($name) : null;
                if (!$tax) {
                    return $read && !$name && user_can($id, 'manage_categories');
                }
                return user_can($id, $method === 'DELETE' ? $tax->cap->delete_terms : $tax->cap->edit_terms);
            case 'files':
            case 'security':
            case 'system':
            case 'malware':
                return user_can($id, 'view_site_health_checks');
            case 'backups':
            case 'database':
            case 'wordfence':
            case 'logs':
            case 'cache':
            case 'options':
            case 'cron':
                return user_can($id, 'manage_options');
            default:
                return false;
        }
    }

    private static function url()
    {
        return admin_url('options-general.php?page=wp-remote-control') . '#wprc-key-reviews';
    }

    // Use uncached, single-row comparisons so concurrent retries cannot both run.
    private static function rows()
    {
        global $wpdb;
        return (array) $wpdb->get_results($wpdb->prepare(
            "SELECT option_name, option_value FROM %i WHERE option_name LIKE %s ORDER BY option_id DESC LIMIT 25",
            $wpdb->options, $wpdb->esc_like(self::PREFIX) . '%'
        ), OBJECT_K);
    }

    public static function clear()
    {
        global $wpdb;
        $wpdb->query($wpdb->prepare("DELETE FROM %i WHERE option_name LIKE %s", $wpdb->options, $wpdb->esc_like(self::PREFIX) . '%'));
        wp_clear_scheduled_hook('wprc_expire_key_reviews');
    }

    public static function expire()
    {
        $next = 0;
        foreach (self::rows() as $row) {
            $data = json_decode($row->option_value, true);
            $expiry = (int) ($data['expires'] ?? 0);
            if ($expiry <= time()) {
                self::compare($row);
            } elseif (!$next || $expiry < $next) {
                $next = $expiry;
            }
        }
        if ($next && !wp_next_scheduled('wprc_expire_key_reviews')) {
            wp_schedule_single_event($next, 'wprc_expire_key_reviews');
        }
    }

    private static function compare($row, $replacement = null)
    {
        global $wpdb;
        if ($replacement === null) {
            return 1 === $wpdb->query($wpdb->prepare(
                "DELETE FROM %i WHERE option_name=%s AND BINARY option_value=%s",
                $wpdb->options, $row->option_name, $row->option_value
            ));
        }
        return 1 === $wpdb->query($wpdb->prepare(
            "UPDATE %i SET option_value=%s WHERE option_name=%s AND BINARY option_value=%s",
            $wpdb->options, wp_json_encode($replacement), $row->option_name, $row->option_value
        ));
    }

    private static function valid($data, $owner)
    {
        return $data && $data['expires'] > time() && (int) get_option(self::OWNER) === $owner
            && self::assigned() && hash_equals($data['binding'], self::binding($owner));
    }

    public static function authorize($request, $slug)
    {
        global $wpdb;
        $owner = (int) get_option(self::OWNER);
        $params = $request->get_params();
        if ($request->get_file_params()) {
            return new WP_Error('wprc_file_input', 'Use the media module with a base64 file.', ['status'=>400]);
        }
        $binding = self::binding($owner);
        $method = $request->get_method();
        $fingerprint = hash_hmac('sha256', serialize([$method, $request->get_route(), $params]), wp_salt('secure_auth'));
        $id = $request->get_header('X-WPRC-Approval');
        if ($id !== null) {
            $row = is_string($id) && preg_match('/^[a-f0-9]{32}$/D', $id) ? (self::rows()[self::PREFIX . $id] ?? null) : null;
            $data = $row ? json_decode($row->option_value, true) : null;
            if (!self::valid($data, $owner) || !$data['approved'] || !hash_equals($data['fingerprint'], $fingerprint) || !self::compare($row)) {
                return new WP_Error('wprc_review_invalid', 'Approval is missing, expired or does not match this request.', ['status'=>403]);
            }
            return true;
        }
        self::expire();
        $pending = self::rows();
        if ($wpdb->last_error) {
            return new WP_Error('wprc_review_unavailable', 'Could not check pending approvals.', ['status'=>503]);
        }
        if (count($pending) >= 20) {
            return new WP_Error('wprc_review_limit', 'Review existing API requests first.', ['status'=>429]);
        }
        // Only show known fields. Omit passwords and binary uploads.
        $preview = array_intersect_key($params, array_flip(explode(' ',
            'action id title content post_type status force confirm username email password role reassign_user_id plugin theme type items hook timestamp sig args all taxonomy name slug description parent post_id author author_email author_url menu_id item_id order url object_id object location file filename alt caption value target'
        )));
        if (isset($preview['args'])) {
            $preview['argument_count'] = count((array) $preview['args']);
            unset($preview['args']);
        }
        if (isset($preview['password'])) {
            $preview['password'] = '[Password hidden]';
        }
        if (isset($preview['file'])) {
            $preview['file'] = 'Upload contents hidden. Only approve files from a trusted source.';
        }
        $details = wp_json_encode($preview, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if (!$details || strlen($details) > 262144) {
            return new WP_Error('wprc_review_size', 'The request is too large to review. Split it into smaller changes.', ['status'=>413]);
        }
        $id = bin2hex(random_bytes(16));
        $data = ['expires'=>time()+self::TTL, 'binding'=>$binding, 'fingerprint'=>$fingerprint, 'approved'=>false,
            'method'=>$method, 'module'=>$slug, 'details'=>$details];
        if (!$wpdb->insert($wpdb->options, ['option_name'=>self::PREFIX.$id, 'option_value'=>wp_json_encode($data), 'autoload'=>'no'])) {
            return new WP_Error('wprc_review_failed', 'The review could not be saved.', ['status'=>503]);
        }
        if (!wp_next_scheduled('wprc_expire_key_reviews')) {
            wp_schedule_single_event($data['expires'], 'wprc_expire_key_reviews');
        }
        return new WP_Error('wprc_review_required', 'Ask the owner to review this request, then retry once with its ID in X-WPRC-Approval.',
            ['status'=>409,'review_id'=>$id,'review_url'=>self::url(),'expires'=>$data['expires']]);
    }

    public static function decision($id, $approve)
    {
        $row = self::rows()[self::PREFIX . $id] ?? null;
        $data = $row ? json_decode($row->option_value, true) : null;
        if (!self::valid($data, get_current_user_id()) || $data['approved']) {
            return false;
        }
        $data['approved'] = true;
        $saved = self::compare($row, $approve ? $data : null);
        if ($saved) {
            WPRC_Core_API::append_log([
                'action'=>($approve ? 'approved' : 'declined') . ' by user ' . get_current_user_id(),
                'endpoint'=>'/wp-remote-control/v1/' . WPRC_Module_Loader::get_available_modules()[$data['module']]['route'],
                'method'=>$data['method'],
                'response_code'=>200, 'response_message'=>'Owner decision', 'execution_time'=>0,
            ]);
        }
        return $saved;
    }

    public static function decide()
    {
        self::post_only();
        $id = sanitize_text_field(wp_unslash($_POST['review_id'] ?? ''));
        if (!preg_match('/^[a-f0-9]{32}$/D', $id) || !in_array($_POST['decision'] ?? null, ['approve','deny'], true)) {
            wp_die('Invalid review.', '', ['response'=>400]);
        }
        check_admin_referer('wprc_key_decision_' . $id);
        if (!self::decision($id, sanitize_key(wp_unslash($_POST['decision'])) === 'approve')) {
            wp_die('This review is unavailable or belongs to another administrator.', '', ['response'=>403]);
        }
        wp_safe_redirect(self::url(), 303);
        exit;
    }

    private static function label($data)
    {
        $module = $data['module'];
        $method = $data['method'];
        $fields = json_decode($data['details'], true);
        $action = $fields['action'] ?? '';
        if ($module === 'plugins') {
            return $method === 'POST' ? 'Activate plugin' : ($method === 'DELETE' && $action === 'delete' ? 'Delete plugin' : 'Deactivate plugin');
        }
        if ($module === 'themes') {
            return $method === 'POST' ? 'Switch the active theme' : 'Delete theme';
        }
        if ($module === 'backups') {
            if ($method === 'GET') {
                return 'Download a private backup';
            }
            return $method === 'DELETE' ? 'Delete backup' : ($action === 'restore' ? 'Replace the site database from backup' : 'Create a backup');
        }
        if ($module === 'updates') {
            return ($fields['items'] ?? '') === 'all' ? 'Install all available updates of the selected type' : 'Install updates';
        }
        if ($module === 'cron') {
            return $method === 'DELETE' ? 'Remove scheduled task' : 'Run scheduled task';
        }
        if ($module === 'cache') {
            return 'Clear cache';
        }
        if ($module === 'options') {
            return 'Change a site setting';
        }
        return ['POST'=>'Create', 'PUT'=>'Edit', 'DELETE'=>'Delete'][$method] ?? 'Review request';
    }

    public static function render()
    {
        if (!self::key()) {
            return;
        }
        $owner = (int) get_option(self::OWNER);
        $assigned = self::assigned();
        echo '<section id="wprc-key-reviews" class="wprc-card"><h2>API key requests</h2>';
        if ($assigned) {
            echo '<p>Key access expires ' . esc_html(wp_date('Y-m-d H:i T', (int) get_option(self::EXPIRES))) . '. Replace the key before then.</p>';
        }
        if (!$assigned) {
            echo '<p>Key access is paused. Assignments last 90 days. Replace old keys before assigning. Assign yourself only if you trust the existing key holder to read the enabled modules, including private data. Each change and backup download requires your approval.</p>';
            if (self::admin(get_current_user_id())) {
                echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
                wp_nonce_field('wprc_key_bind');
                echo '<input type="hidden" name="action" value="wprc_key_bind"><button class="button">Assign this key to my account</button></form>';
            }
        } elseif ($owner !== get_current_user_id()) {
            echo '<p>Only the administrator assigned to this key can review its requests.</p>';
        } else {
            echo '<p>You review changes and backup downloads for this key. Only approve requests you recognize. Approval covers the listed parameters and applies to the site as it stands when the request runs. The integration must retry the same request within 10 minutes of submission.</p>';
            $found = false;
            foreach (self::rows() as $name=>$row) {
                $data = json_decode($row->option_value, true);
                if (!self::valid($data, $owner)) {
                    continue;
                }
                $id = substr($name, strlen(self::PREFIX));
                $found = true;
                $modules = WPRC_Module_Loader::get_available_modules();
                echo '<hr><h3>' . esc_html(self::label($data) . ' · ' . $modules[$data['module']]['label']) . '</h3>';
                echo '<p>Request <code>' . esc_html($id) . '</code> expires at ' . esc_html(wp_date('H:i:s T', $data['expires'])) . '</p>';
                echo '<pre style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:20em;overflow:auto">' . esc_html($data['details']) . '</pre>';
                if ($data['approved']) {
                    echo '<p>Approved for one matching request.</p>';
                    continue;
                }
                echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
                wp_nonce_field('wprc_key_decision_' . $id);
                echo '<input type="hidden" name="action" value="wprc_key_decision"><input type="hidden" name="review_id" value="' . esc_attr($id) . '">';
                echo '<button name="decision" value="approve" class="button button-primary">Approve once</button> ';
                echo '<button name="decision" value="deny" class="button">Decline</button></form>';
            }
            if (!$found) {
                echo '<p>No requests waiting for review.</p>';
            }
        }
        echo '</section>';
    }
}
