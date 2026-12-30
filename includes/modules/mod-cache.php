<?php
if (!defined('ABSPATH')) { exit; }

class WPRC_Module_Cache
{
    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/cache', array(
            'methods'  => 'GET,POST,DELETE',
            'callback' => array($this, 'handle'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/manage-cache',
            'endpoint' => WPRC_Core_API::endpoint('cache'),
            'label' => 'Cache Management',
            'description' => 'View cache info and clear caches',
            'methods' => array('GET', 'POST', 'DELETE'),
            'auth_required' => true,
            'auth_type' => 'bearer'
        ));
    }

    public function handle($request)
    {
        $method = $request->get_method();

        switch ($method) {
            case 'GET':
                $response = $this->get_cache_info($request);
                break;
            case 'POST':
            case 'DELETE':
                $response = $this->clear_cache($request);
                break;
            default:
                $response = new WP_REST_Response(array('error' => 'Method not allowed'), 405);
        }

        return $response;
    }

    /**
     * Page-cache plugins this module can purge, with whether each is active
     * and the call its developers document for purging the whole cache.
     */
    private function page_caches()
    {
        // These hook names belong to the installed plugins. Only use the
        // documented hooks below and never accept a hook from a request.
        $caches = array(
            'WP Rocket' => array(
                'active' => function_exists('rocket_clean_domain'),
                'purge' => function () { rocket_clean_domain(); },
            ),
            'W3 Total Cache' => array(
                'active' => function_exists('w3tc_flush_all'),
                'purge' => function () { w3tc_flush_all(); },
            ),
            'WP Super Cache' => array(
                'active' => function_exists('wp_cache_clear_cache'),
                'purge' => function () { wp_cache_clear_cache(); },
            ),
            'SiteGround Optimizer' => array(
                'active' => function_exists('sg_cachepress_purge_cache'),
                'purge' => function () { sg_cachepress_purge_cache(); },
            ),
            'WP Fastest Cache' => array(
                'active' => function_exists('wpfc_clear_all_cache'),
                'purge' => function () { wpfc_clear_all_cache(); },
            ),
        );
        foreach ([
            'LiteSpeed Cache' => 'litespeed_purge_all',
            'Breeze' => 'breeze_clear_all_cache',
            'Nginx Helper' => 'rt_nginx_helper_purge_all',
        ] as $name => $hook) {
            $caches[$name] = [
                'active' => has_action($hook) !== false,
                'purge' => static function () use ($hook) { do_action($hook); },
            ];
        }
        if (!$caches['LiteSpeed Cache']['active'] && class_exists('LiteSpeed_Cache_API')
            && is_callable(['LiteSpeed_Cache_API', 'purge_all'])) {
            $caches['LiteSpeed Cache'] = ['active'=>true, 'purge'=>['LiteSpeed_Cache_API', 'purge_all']];
        }
        return $caches;
    }

    private function detected_page_caches()
    {
        return array_keys(array_filter($this->page_caches(), function ($cache) {
            return $cache['active'];
        }));
    }

    private function get_cache_info($request)
    {
        global $wpdb;

        // LIKE patterns are escaped: an unescaped "_" matches any character.
        $counts = $wpdb->get_row($wpdb->prepare(
            "SELECT COUNT(*) AS total, COUNT(CASE WHEN option_name LIKE %s AND option_value < %d THEN 1 END) AS expired
             FROM %i WHERE option_name LIKE %s OR option_name LIKE %s",
            $wpdb->esc_like('_transient_timeout_') . '%', time(), $wpdb->options,
            $wpdb->esc_like('_transient_') . '%', $wpdb->esc_like('_site_transient_') . '%'
        ));
        if (!$counts || $wpdb->last_error) {
            return new WP_REST_Response(['error' => 'Could not count cached entries.'], 500);
        }
        $transient_count = $counts->total;
        $expired_transients = $counts->expired;

        // Check if object cache is enabled
        $object_cache_enabled = wp_using_ext_object_cache();
        $object_cache_type = 'Database (Default)';

        if ($object_cache_enabled) {
            if (defined('WP_REDIS_VERSION')) {
                $object_cache_type = 'Redis';
            } elseif (defined('MEMCACHED_VERSION')) {
                $object_cache_type = 'Memcached';
            } else {
                $object_cache_type = 'External (Unknown)';
            }
        }

        $page_caches = $this->detected_page_caches();

        return new WP_REST_Response(array(
            'success' => true,
            'cache_info' => array(
                'transients_count' => (int) $transient_count,
                'expired_transients' => (int) $expired_transients,
                'transients_in_object_cache' => $object_cache_enabled,
                'object_cache_enabled' => $object_cache_enabled,
                'object_cache_type' => $object_cache_type,
                'cache_plugins' => $page_caches,
                'page_caches_supported' => array_keys($this->page_caches()),
                'wp_cache_constant' => defined('WP_CACHE') && WP_CACHE
            )
        ), 200);
    }

    private function clear_cache($request)
    {
        // Clearing is destructive on a live site, so the scope must be named;
        // a missing or mistyped action must not fall through to 'all'.
        $actions = array('transients', 'expired_transients', 'object_cache', 'rewrite_rules', 'page_cache', 'all');
        $action = (string) $request->get_param('action');
        if (!in_array($action, $actions, true)) {
            return new WP_REST_Response(array(
                'error' => 'An action is required: ' . implode(', ', $actions)
            ), 400);
        }
        $results = array();
        $messages = array();
        $failed = array();

        if ($action === 'transients' || $action === 'all') {
            $cleared = $this->delete_transients();
            if ($cleared === false) {
                return new WP_REST_Response(['error'=>'Could not clear temporary entries.'], 500);
            }
            $results = array_merge($results, $cleared);
            // "all" flushes the whole object cache below anyway.
            if ($action === 'transients' && !empty($results['note'])) {
                $messages[] = $results['note'];
            }
        }

        if ($action === 'expired_transients') {
            $removed = $this->delete_expired_transients();
            if ($removed === false) {
                return new WP_REST_Response(['error'=>'Could not read expired entries.'], 500);
            }
            $results['expired_transients_deleted'] = $removed;
        }

        if ($action === 'object_cache' || $action === 'all') {
            $results['object_cache_flushed'] = wp_cache_flush();
        }

        if ($action === 'rewrite_rules' || $action === 'all') {
            flush_rewrite_rules();
            $results['rewrite_rules_flushed'] = true;
        }

        if ($action === 'page_cache' || $action === 'all') {
            $page = $this->purge_page_caches();
            $results['page_caches_purged'] = $page['purged'];
            $failed = $page['failed'];
            if (empty($page['purged']) && empty($page['failed'])) {
                $messages[] = 'No supported page cache plugin is active, so there was no page cache to purge. Host-level caches (for example Cloudflare or the host\'s own cache) are not cleared.';
            } elseif (!empty($page['purged'])) {
                $messages[] = 'Page cache purged: ' . implode(', ', $page['purged']) . '.';
            }
        }

        if (!empty($failed)) {
            return new WP_REST_Response(array(
                'success' => false,
                'error' => 'Could not purge: ' . implode('; ', $failed),
                'action' => $action,
                'results' => $results
            ), 500);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'message' => $messages ? implode(' ', $messages) : 'Cache cleared successfully',
            'action' => $action,
            'results' => $results
        ), 200);
    }

    private function delete_transients()
    {
        global $wpdb;

        $deleted = $wpdb->query($wpdb->prepare(
            "DELETE FROM %i WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->options,
            $wpdb->esc_like('_transient_') . '%',
            $wpdb->esc_like('_site_transient_') . '%'
        ));
        if ($deleted === false) {
            return false;
        }
        // Bulk deletion bypasses the options API. Discard its autoloaded copy.
        wp_cache_delete('alloptions', 'options');
        $result = array('transients_deleted' => (int) $deleted);

        // With a persistent object cache, transients are kept there instead
        // of in the options table.
        if (wp_using_ext_object_cache()) {
            if (function_exists('wp_cache_supports') && wp_cache_supports('flush_group')) {
                wp_cache_flush_group('transient');
                wp_cache_flush_group('site-transient');
                $result['object_cache_transients_flushed'] = true;
            } else {
                $result['object_cache_transients_flushed'] = false;
                $result['note'] = 'This site keeps transients in its object cache, which cannot clear them on their own. Flush the object cache to remove them.';
            }
        }

        return $result;
    }

    private function delete_expired_transients()
    {
        global $wpdb;

        $expired_keys = $wpdb->get_col($wpdb->prepare(
            "SELECT option_name FROM %i WHERE option_name LIKE %s AND option_value < %d", $wpdb->options,
            $wpdb->esc_like('_transient_timeout_') . '%',
            time()
        ));

        if ($wpdb->last_error) {
            return false;
        }
        $deleted = 0;
        foreach ($expired_keys as $key) {
            if (delete_transient(substr($key, strlen('_transient_timeout_')))) {
                $deleted++;
            }
        }
        return $deleted;
    }

    /**
     * Purge every active page-cache plugin this module supports. A failure
     * in one does not stop the others.
     */
    private function purge_page_caches()
    {
        $purged = array();
        $failed = array();
        foreach ($this->page_caches() as $name => $cache) {
            if (!$cache['active']) {
                continue;
            }
            try {
                call_user_func($cache['purge']);
                $purged[] = $name;
            } catch (Throwable $e) {
                $failed[] = $name . ': ' . $e->getMessage();
            }
        }
        return array('purged' => $purged, 'failed' => $failed);
    }
}
