<?php
defined('ABSPATH') || exit;

/**
 * Narrow views of the installed modules. Only the connection controller may
 * dispatch these methods, after checking site grants and consuming approvals.
 * No client-selected callback, HTTP verb, URL or raw REST arguments.
 */
final class WPRC_AI_Tools
{
    private $core;
    private $catalog = array();
    private $caps = array();

    public function __construct(WPRC_Core_API $core)
    {
        $this->core = $core;
        $id = ['type'=>'integer', 'minimum'=>1, 'maximum'=>2147483647];
        $str = static function ($max) {
            return ['type'=>'string', 'minLength'=>1, 'maxLength'=>$max];
        };
        $tax = ['type'=>'string', 'enum'=>['category','post_tag']];
        $body = ['title'=>$str(180), 'text'=>$str(12000) + ['description'=>'Plain text. Each line is a paragraph. Start a line with ## for a heading. No HTML or shortcodes.']];
        $this->tool('search_content','content','Find published posts and pages by title.', ['query'=>$str(150)], 'edit_posts');
        $this->tool('create_draft','content','Create a draft post with editable blocks.', $body, 'edit_posts', true);
        $this->tool('create_page','content','Create a draft page with editable blocks.', $body, 'edit_pages', true);
        $this->tool('edit_content','content','Replace the full title and body of a draft or published post or page. Published edits go live.', ['id'=>$id]+$body, 'edit_posts', true);
        $this->tool('publish_content','content','Publish a draft post or page on the public site.', ['id'=>$id], 'edit_posts', true);
        $this->tool('list_plugins','plugins','List installed plugins and active versions.', [], 'activate_plugins');
        $this->tool('activate_plugin','plugins','Activate an installed plugin. Its code will run on the site.', ['plugin'=>$str(200)], 'activate_plugins', true);
        $this->tool('deactivate_plugin','plugins','Deactivate an installed plugin. Its features may stop working.', ['plugin'=>$str(200)], 'activate_plugins', true);
        $this->tool('switch_theme','themes','Activate an installed theme. This changes the live site design.', ['theme'=>$str(100)], 'switch_themes', true);
        $this->tool('list_themes','themes','List installed themes and active versions.', [], 'switch_themes');
        $this->tool('check_updates','updates','Check available plugin, theme and WordPress updates.', [], 'update_plugins');
        $this->tool('update_plugin','updates','Install one available WordPress.org plugin update by plugin file.', ['plugin'=>$str(200)], 'update_plugins', true);
        $this->tool('update_theme','updates','Install one available WordPress.org theme update by theme slug.', ['theme'=>$str(100)], 'update_themes', true);
        $this->tool('site_health','system','Check WordPress and PHP versions and resource limits.');
        $this->tool('user_counts','users','Count site users and administrators.', [], 'list_users');
        $this->tool('cron_summary','cron','Count scheduled and overdue tasks.');
        $this->tool('list_terms','taxonomies','List categories or tags and post counts.', ['taxonomy'=>$tax], 'manage_categories');
        $this->tool('create_term','taxonomies','Create a category or tag.', ['taxonomy'=>$tax,'name'=>$str(120)], 'manage_categories', true);
        $this->tool('comment_counts','comments','Count approved comments and comments awaiting moderation.', [], 'moderate_comments');
        $this->tool('hold_comment','comments','Move one approved comment back to moderation.', ['id'=>$id], 'moderate_comments', true);
        $this->tool('list_menus','menus','List classic navigation menus.', [], 'edit_theme_options');
        $this->tool('add_menu_page','menus','Add a published page to a classic menu.', ['menu_id'=>$id,'page_id'=>$id,'title'=>$str(120)], 'edit_theme_options', true);
        $this->tool('list_media','media','List recent images attached to public posts and pages.', [], 'upload_files');
        $this->tool('set_image_alt','media','Replace alternative text for an image.', ['id'=>$id,'alt'=>$str(500)], 'upload_files', true);
        $this->tool('cache_status','cache','Check object cache and detected page caches.');
        $this->tool('clear_page_cache','cache','Purge supported page caches across this site.', [], 'manage_options', true);
        $this->tool('audit_count','logs','Count entries in the remote API audit log.');
        $this->tool('reading_settings','options','Check posts per page, search visibility and comment defaults.');
        $this->tool('set_posts_per_page','options','Change the number of posts per blog page.', ['count'=>['type'=>'integer','minimum'=>1,'maximum'=>100]], 'manage_options', true);
        $this->tool('directory_summary','files','Count entries in the plugins or themes folder.', ['folder'=>['type'=>'string','enum'=>['plugins','themes']]]);
        $this->tool('database_summary','database','Report table count and storage size.');
        $this->tool('backup_summary','backups','Count saved backups and check retention.');
        $this->tool('backup_database','backups','Create a database backup. Retention can remove older copies.', [], 'manage_options', true);
        $this->tool('security_summary','security','Check security score and counts by severity.');
        $this->tool('quick_scan','malware','Run a limited malware check. Return counts only.');
        $this->tool('wordfence_summary','wordfence','Check the last Wordfence scan and open issue counts.');
    }

    private function tool($name, $module, $description, $fields = [], $cap = 'manage_options', $write = false)
    {
        $this->caps[$name] = $cap;
        $this->catalog[$name] = [
            'module'=>$module, 'write'=>$write, 'sensitive'=>$write,
            'description'=>$description . ($write ? ' Requires owner approval in WordPress.' : ''),
            'inputSchema'=>['type'=>'object', 'properties'=>$fields ?: (object)[], 'required'=>array_keys($fields), 'additionalProperties'=>false],
        ];
    }

    public function catalog()
    {
        return $this->catalog;
    }

    private function error($msg = 'This action is unavailable for the selected item.')
    {
        return new WP_Error('wprc_ai_action', $msg);
    }

    public function validate($name, $args)
    {
        if (!is_string($name) || !isset($this->catalog[$name]) || !is_array($args)) {
            return $this->error();
        }
        $tool = $this->catalog[$name];
        if (!isset($this->core->get_registered_modules()[$tool['module']])
            || !current_user_can('manage_options') || !current_user_can($this->caps[$name])) {
            return $this->error();
        }
        $fields = (array)$tool['inputSchema']['properties'];
        if (array_diff_key($args, $fields) || array_diff_key($fields, $args)) {
            return $this->error('Use only the required fields.');
        }
        foreach ($fields as $key=>$rule) {
            $v = $args[$key];
            if (isset($rule['enum'])) {
                $ok = in_array($v, $rule['enum'], true);
            } elseif ($rule['type'] === 'integer') {
                $ok = is_int($v) && $v >= $rule['minimum'] && $v <= $rule['maximum'];
            } else {
                $ok = is_string($v) && strlen($v) <= 4 * $rule['maxLength'] && trim($v) !== ''
                    && preg_match('/[<>\[\]\x00-\x09\x0B-\x1F\x7F\p{Cf}]/u', $v) === 0
                    && preg_match_all('/./us', $v) <= $rule['maxLength']
                    && ($key === 'text' || (sanitize_text_field($v) === $v && $v !== '0'));
            }
            if (!$ok) {
                return $this->error('Invalid value for ' . $key . '. Use the specified type, limits and plain text only.');
            }
        }
        return true;
    }

    private function call($module, $args = [], $method = 'GET')
    {
        $callbacks = ['database'=>'get_database_diagnostics', 'security'=>'security_scan', 'files'=>'list_application_directory',
            'wordfence'=>'get_scan_results', 'system'=>'get_system_info'];
        $callback = $callbacks[$module] ?? 'handle';
        $instance = $this->core->get_registered_modules()[$module] ?? null;
        if (!$instance) {
            return $this->error();
        }
        $request = new WP_REST_Request($method);
        foreach ($args as $k=>$v) {
            $request->set_param($k, $v);
        }
        $response = $instance->$callback($request);
        if ($response instanceof WP_REST_Response && $response->get_status() < 300) {
            $data = $response->get_data();
            if (is_array($data) && !empty($data['success'])) {
                return $data;
            }
        }
        return $this->error('The WordPress module could not complete the request.');
    }

    private function public_post($id)
    {
        $p = $id ? get_post($id) : null;
        return $p && in_array($p->post_type, ['post','page'], true) && $p->post_status === 'publish' && $p->post_password === '';
    }

    private function blocks($text)
    {
        $blocks = [];
        foreach (explode("\n", $text) as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            if (strpos($line, '## ') === 0) {
                $blocks[] = '<!-- wp:heading -->' . "\n" . '<h2 class="wp-block-heading">' . esc_html(substr($line, 3)) . "</h2>\n<!-- /wp:heading -->";
            } else {
                $blocks[] = "<!-- wp:paragraph -->\n<p>" . esc_html($line) . "</p>\n<!-- /wp:paragraph -->";
            }
        }
        return implode("\n\n", $blocks);
    }

    // The same plan supplies both the human-readable review and the module request.
    private function plan($name, $a)
    {
        $module = $this->catalog[$name]['module'];
        $method = 'POST';
        $before = [];
        $args = $a;
        switch ($name) {
            case 'create_page':
            case 'create_draft':
                $type = get_post_type_object($name === 'create_page' ? 'page' : 'post');
                if (!$type || !current_user_can($type->cap->create_posts)) {
                    return $this->error();
                }
                $args = ['post_type'=>$type->name,'status'=>'draft',
                    'title'=>$a['title'],'content'=>$this->blocks($a['text'])];
                break;
            case 'edit_content':
            case 'publish_content':
                $p = get_post($a['id']);
                if (!$p || !in_array($p->post_type, ['post','page'], true) || $p->post_password !== ''
                    || !in_array($p->post_status, ['draft','publish'], true) || !current_user_can('edit_post', $p->ID)
                    || ($name === 'publish_content' && $p->post_status !== 'draft')
                    || (($name === 'publish_content' || $p->post_status === 'publish')
                        && !current_user_can(get_post_type_object($p->post_type)->cap->publish_posts))) {
                    return $this->error();
                }
                $before = ['id'=>$p->ID, 'type'=>$p->post_type,'status'=>$p->post_status, 'title'=>$p->post_title,
                    'body'=>$p->post_content,'excerpt'=>$p->post_excerpt, 'author'=>$p->post_author, 'slug'=>$p->post_name,
                    'date'=>$p->post_date, 'modified'=>$p->post_modified_gmt];
                $method = 'PUT';
                $args = ['id'=>$p->ID] + ($name === 'publish_content' ? ['status'=>'publish']
                    : ['title'=>$a['title'],'content'=>$this->blocks($a['text'])]);
                break;
            case 'set_image_alt':
                if (!wp_attachment_is_image($a['id']) || !current_user_can('edit_post', $a['id'])) {
                    return $this->error();
                }
                $method = 'PUT';
                $before = ['title'=>get_the_title($a['id']), 'file'=>wp_basename((string)get_attached_file($a['id'])),
                    'alt'=>get_post_meta($a['id'], '_wp_attachment_image_alt', true)];
                break;
            case 'hold_comment':
                $c = get_comment($a['id']);
                if (!$c || $c->comment_approved !== '1' || !current_user_can('edit_comment', $a['id'])) {
                    return $this->error();
                }
                $before = ['post_id'=>$c->comment_post_ID, 'comment'=>$c->comment_content, 'status'=>'approved'];
                $args['status'] = '0';
                $method = 'PUT';
                break;
            case 'add_menu_page':
                $menu = wp_get_nav_menu_object($a['menu_id']);
                if (!$menu || !$this->public_post($a['page_id']) || get_post_type($a['page_id']) !== 'page') {
                    return $this->error();
                }
                $before = ['menu'=>$menu->name, 'items'=>wp_list_pluck(wp_get_nav_menu_items($menu) ?: [], 'title','ID'),
                    'destination'=>get_permalink($a['page_id'])];
                $args = ['menu_id'=>$a['menu_id'],'object'=>'page','type'=>'post_type','object_id'=>$a['page_id'],'title'=>$a['title']];
                break;
            case 'create_term':
                $taxonomy = get_taxonomy($a['taxonomy']);
                if (!$taxonomy || !current_user_can($taxonomy->cap->edit_terms)) {
                    return $this->error();
                }
                if (term_exists($a['name'], $a['taxonomy'])) {
                    return $this->error('This term already exists.');
                }
                break;
            case 'set_posts_per_page':
                $before = ['posts_per_page'=>get_option('posts_per_page')];
                $args = ['name'=>'posts_per_page','value'=>$a['count']];
                break;
            case 'clear_page_cache':
                $data = $this->call('cache');
                if (is_wp_error($data) || empty($data['cache_info']['cache_plugins'])) {
                    return $this->error('No supported page cache detected.');
                }
                $before = $data['cache_info']['cache_plugins'];
                $args = ['action'=>'page_cache'];
                break;
            case 'backup_database':
                if (!WPRC_Backup_Crypto::ready()) {
                    return $this->error(WPRC_Backup_Crypto::SETUP);
                }
                $data = $this->call('backups');
                if (is_wp_error($data)) {
                    return $data;
                }
                $before = ['keep_per_type'=>$data['keep_per_type'], 'existing'=>array_values(array_filter($data['backups'],
                    static function ($item) { return $item['type'] === 'db'; }))];
                $args = ['type'=>'database'];
                break;
            case 'activate_plugin':
            case 'deactivate_plugin':
                require_once ABSPATH . 'wp-admin/includes/plugin.php';
                $file = $a['plugin'];
                $cap = $name === 'activate_plugin' ? 'activate_plugin' : 'deactivate_plugin';
                $info = get_plugins()[$file] ?? null;
                if (!$info || is_multisite() || !current_user_can($cap, $file) || validate_file($file)
                    || dirname($file) === dirname(plugin_basename(WPRC_PLUGIN_FILE))
                    || is_plugin_active($file) === ($name === 'activate_plugin')) {
                    return $this->error();
                }
                $path = path_join(WPRC_Paths::plugins(), $file);
                if (!is_file($path) || !is_readable($path)) {
                    return $this->error();
                }
                $digest = hash_file('sha256', $path);
                if ($digest === false) {
                    return $this->error();
                }
                $method = $name === 'activate_plugin' ? 'POST' : 'PUT';
                $before = ['name'=>$info['Name'],'version'=>$info['Version'],'active'=>is_plugin_active($file),
                    'main_file_sha256'=>$digest];
                break;
            case 'switch_theme':
                $theme = wp_get_themes(['allowed'=>true])[$a['theme']] ?? null;
                if (!$theme || $theme->errors() || is_multisite() || get_stylesheet() === $a['theme']) {
                    return $this->error();
                }
                $before = ['current'=>get_stylesheet(), 'new_theme'=>$theme->get('Name'), 'version'=>$theme->get('Version'),
                    'template'=>$theme->get_template()];
                break;
            case 'update_plugin':
            case 'update_theme':
                $type = $name === 'update_plugin' ? 'plugins' : 'themes';
                $item = reset($a);
                $before = $this->offer($type, $item);
                if (is_wp_error($before)) {
                    return $before;
                }
                $args = ['type'=>$type,'items'=>[$item]];
                break;
            default:
                return $this->error();
        }
        return compact('module', 'before', 'args', 'method');
    }

    private function offer($type, $item)
    {
        if (is_multisite() || !wp_is_file_mod_allowed('automatic_updater') || preg_match('/^[a-zA-Z0-9_.-]+(?:\/[a-zA-Z0-9_.-]+)?$/D', $item) !== 1
            || strpos($item, '..') !== false) {
            return $this->error();
        }
        if ($type === 'plugins') {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
            $current = get_plugins()[$item]['Version'] ?? '';
            if (dirname($item) === dirname(plugin_basename(WPRC_PLUGIN_FILE))) {
                return $this->error();
            }
        } else {
            $current = wp_get_theme($item)->get('Version');
        }
        $updates = get_site_transient('update_' . $type);
        $offer = (array)($updates->response[$item] ?? []);
        $package = $offer['package'] ?? '';
        $version = $offer['new_version'] ?? '';
        $slug = $type === 'plugins' ? ($offer['slug'] ?? '') : $item;
        $expected = 'https://downloads.wordpress.org/' . rtrim($type, 's') . '/' . $slug . '.' . $version . '.zip';
        if (!$current || ($updates->checked[$item] ?? '') !== $current || !$version || !version_compare($version, $current, '>')
            || !preg_match('/^[a-zA-Z0-9_-]+$/D', $slug) || !preg_match('/^[a-zA-Z0-9._-]+$/D', $version)
            || ($type === 'plugins' && dirname($item) !== '.' && dirname($item) !== $slug)
            || $package !== $expected) {
            return $this->error('No matching WordPress.org update. Check available updates again.');
        }
        return ['installed'=>$current, 'upgrade_to'=>$version, 'package'=>$package];
    }

    public function preview($name, $args)
    {
        $valid = $this->validate($name, $args);
        if (is_wp_error($valid)) {
            return $valid;
        }
        $plan = $this->plan($name, $args);
        if (is_wp_error($plan)) {
            return $plan;
        }
        return $this->describe_plan($name, $plan);
    }

    private function describe_plan($name, $plan)
    {
        $flags = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT;
        $old = wp_json_encode($plan['before'], $flags);
        $new = wp_json_encode($plan['args'], $flags);
        if ($old === false || $new === false || strlen($old . $new) > 65536) {
            return $this->error('This change is too large to review here.');
        }
        return $this->catalog[$name]['description'] . "\n" . home_url('/') . "\n"
            . ($plan['before'] ? "Current details\n$old\n" : '') . "Requested action\n$new";
    }

    public function execute($name, $args, $approved_digest = null)
    {
        $valid = $this->validate($name, $args);
        if (is_wp_error($valid)) {
            return $valid;
        }
        if (!$this->catalog[$name]['write']) {
            return $this->read($name, $args);
        }
        $plan = $this->plan($name, $args);
        if (is_wp_error($plan)) {
            return $plan;
        }
        // The exact plan sent to the module must still match the owner's review.
        if ($approved_digest !== null) {
            $description = $this->describe_plan($name, $plan);
            if (!is_string($description) || !hash_equals($approved_digest, hash('sha256', $description))) {
                return $this->error('The reviewed change is out of date.');
            }
        }
        $module = $plan['module'];
        if ($module === 'updates') {
            $guard = static function ($result, $package) use ($plan) {
                if ($result !== false || $package !== $plan['before']['package']) {
                    return new WP_Error('wprc_package', 'Update package changed.');
                }
                return false;
            };
            add_filter('upgrader_pre_download', $guard, PHP_INT_MAX, 2);
        }
        try {
            $data = $this->call($module, $plan['args'], $plan['method']);
        } finally {
            if (isset($guard)) {
                remove_filter('upgrader_pre_download', $guard, PHP_INT_MAX);
            }
        }
        if (is_wp_error($data)) {
            return $data;
        }
        if ($module === 'content') {
            $id = absint($data['post_id'] ?? $args['id'] ?? 0);
            $saved = $id ? get_post($id) : null;
            $type = $plan['args']['post_type'] ?? $plan['before']['type'];
            $status = $plan['args']['status'] ?? $plan['before']['status'];
            if (!$saved || $saved->post_status !== $status || $saved->post_type !== $type) {
                return new WP_Error('wprc_saved_state', 'Check the saved item before retrying.', ['post_id'=>$id]);
            }
            return ['success'=>true, 'post_id'=>$id, 'status'=>$status];
        }
        if (($module === 'plugins' && is_plugin_active($args['plugin']) !== ($name === 'activate_plugin'))
            || ($module === 'themes' && get_stylesheet() !== $args['theme'])
            || ($module === 'media' && $data['media']['alt'] !== $args['alt'])
            || ($module === 'options' && (int)get_option('posts_per_page') !== $args['count'])
            || ($module === 'cache' && empty($data['results']['page_caches_purged']))) {
            return $this->error('WordPress could not confirm the change.');
        }
        if ($module === 'updates' && empty($data['updated'])) {
            return $this->error('The update was skipped. Check available updates again.');
        }
        return array_intersect_key($data, array_flip(['success','term_id','item_id']));
    }

    private function search($query)
    {
        $ids = get_posts(['s'=>$query,'search_columns'=>['post_title'],'post_type'=>['post','page'],
            'post_status'=>'publish','has_password'=>false, 'fields'=>'ids', 'numberposts'=>25, 'suppress_filters'=>false]);
        $posts = [];
        foreach ($ids as $id) {
            if (!$this->public_post($id) || !current_user_can('read_post', $id)) {
                continue;
            }
            $data = $this->call('content', ['action'=>'get','id'=>$id]);
            if (is_wp_error($data)) {
                return $data;
            }
            $posts[] = array_intersect_key($data['post'], array_flip(['id','title','type','status']));
        }
        return ['posts'=>$posts];
    }

    private function read($name, $a)
    {
        $module = $this->catalog[$name]['module'];
        switch ($module) {
            case 'content':
                return $this->search($a['query']);
            case 'users':
                $a = ['action'=>'count'];
                break;
            case 'comments':
                $counts = [];
                foreach (['approve'=>'approved','hold'=>'pending'] as $status=>$key) {
                    $data = $this->call('comments', ['status'=>$status,'per_page'=>1]);
                    if (is_wp_error($data)) {
                        return $data;
                    }
                    $counts[$key] = (int)$data['total'];
                }
                return $counts;
            case 'malware':
                $a = ['action'=>'quick'];
                break;
            case 'logs':
                $total = WPRC_Core_API::api_log_count();
                return $total === null ? $this->error() : ['total'=>$total];
            case 'wordfence':
                $a = ['per_page'=>1];
                break;
        }
        $d = $this->call($module, $a);
        if (is_wp_error($d)) {
            return $d;
        }
        $pick = static function ($row, $keys) {
            return array_intersect_key($row, array_flip($keys));
        };
        $lists = [
            'plugins'=>['plugins',['file','name','version','active']],
            'themes'=>['themes',['slug','name','version','active']],
            'taxonomies'=>['terms',['id','name','count']],
            'media'=>['media',['id','title','mime_type']],
            'menus'=>['menus',['id','name','count']],
        ];
        if (isset($lists[$module])) {
            [$field, $keys] = $lists[$module];
            $items = [];
            foreach ($d[$field] as $row) {
                if ($module === 'media' && (!wp_attachment_is_image($row['id']) || !current_user_can('read_post', $row['id']) || !$this->public_post(wp_get_post_parent_id($row['id'])))) {
                    continue;
                }
                $items[] = $pick($row, $keys);
            }
            return [$field=>$items];
        }
        switch ($module) {
            case 'updates':
                // The module exposes availability booleans, never package URLs.
                return $pick($d, ['plugins','themes','core']);
            case 'system':
                return $pick($d['system_info'], ['wordpress_version','php_version','memory_limit','upload_max_filesize']);
            case 'users':
                return ['total'=>(int)$d['counts']['total_users'],'administrators'=>(int)($d['counts']['avail_roles']['administrator'] ?? 0)];
            case 'cron':
                $now = time();
                return ['scheduled'=>count($d['events']), 'overdue'=>count(array_filter($d['events'],
                    static function ($e) use ($now) { return $e['timestamp'] < $now; }))];
            case 'cache':
                return $pick($d['cache_info'], ['object_cache_enabled','object_cache_type','cache_plugins','expired_transients']);
            case 'options':
                return $pick(array_column($d['options'],'value','name'), ['posts_per_page','blog_public','default_comment_status']);
            case 'files':
                return ['entries'=>count($d['files']), 'truncated'=>$d['truncated']];
            case 'database':
                return $pick($d['database_info'], ['wordpress_table_count','data_bytes','index_bytes','total_bytes']);
            case 'backups':
                return $pick($d, ['total','keep_per_type']);
            case 'security':
                return $pick($d, ['security_score','grade','summary']);
            case 'malware':
                return $pick($d, ['threat_level','threats_found','warnings_found','files_scanned']);
            case 'wordfence':
                return ['state'=>$d['state'], 'last_scan_end'=>$d['scan']['last_scan_end'] ?? null,
                    'counts'=>$d['results']['counts'] ?? null];
        }
        return $this->error();
    }
}
