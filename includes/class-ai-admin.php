<?php
defined('ABSPATH') || exit;

trait WPRC_AI_Admin
{
    private function admin_hooks()
    {
        add_action('admin_menu', function () {
            add_options_page('AI connections', 'AI connections', 'manage_options', 'wprc-ai', [$this, 'settings']);
        });
        add_action('admin_post_wprc_ai_enable', [$this, 'enable']);
        add_action('admin_post_wprc_ai_revoke', [$this, 'disconnect']);
        add_action('admin_post_wprc_ai_review', [$this, 'review']);
        add_action('admin_post_nopriv_wprc_ai_review', [$this, 'review']);
    }

    private static function stop($text = 'Only the administrator who enabled AI connections can do this.', $code = 403)
    {
        wp_die(esc_html($text), 'SuperSite MCP', ['response'=>absint($code)]);
    }

    private static function form($action, $id = '')
    {
        echo '<form method="post" action="'.esc_url(admin_url('admin-post.php')).'">';
        echo '<input type="hidden" name="action" value="wprc_ai_'.esc_attr($action).'">';
        echo '<input type="hidden" name="'.($action === 'enable' ? 'enabled' : 'id').'" value="'.esc_attr($id).'">';
        wp_nonce_field('wprc_ai_'.$action.'_'.$id, '_wpnonce', false);
    }

    private static function back()
    {
        wp_safe_redirect(admin_url('options-general.php?page=wprc-ai'), 303);
        exit;
    }

    public function enable()
    {
        if (!in_array($_POST['enabled'] ?? null, ['0','1'], true)) {
            self::stop('Choose whether to enable or disable direct connections.', 400);
        }
        $enabled = sanitize_text_field(wp_unslash($_POST['enabled']));
        if (sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'] ?? '')) !== 'POST'
            || !is_string($_POST['_wpnonce'] ?? null)
            || !wp_verify_nonce(sanitize_text_field(wp_unslash($_POST['_wpnonce'])), 'wprc_ai_enable_' . $enabled)) {
            self::stop('This form has expired. Open it again from WordPress.');
        }
        $uid = get_current_user_id();
        if (!self::administrator($uid) || ($this->owner() && $this->owner() !== $uid)) {
            self::stop();
        }
        if ($enabled === '1') {
            if (!$this->supported() || !self::install()) {
                self::stop('Check HTTPS, permalinks and database permissions before connecting.');
            }
            if (!$this->owner() && !add_option('wprc_ai_owner', $uid, '', false)) {
                self::stop('Reopen AI connections to check the current owner.', 409);
            }
            if (!wp_next_scheduled('wprc_ai_cleanup')) {
                wp_schedule_event(time()+HOUR_IN_SECONDS, 'hourly', 'wprc_ai_cleanup');
            }
        } elseif (!self::deactivate()) {
            self::stop('WordPress could not confirm that all connection data was cleared. Check database permissions before reconnecting.', 503);
        } else {
            WPRC_Security_Events::record('All apps disconnected', '', ['owner'=>$uid]);
        }
        self::back();
    }

    public function disconnect()
    {
        $id = sanitize_text_field(wp_unslash($_POST['id'] ?? ''));
        if (!preg_match('/^[0-9a-f]{32}$/D', $id) || !$this->owner() || $this->owner() !== get_current_user_id() || !current_user_can('manage_options')) {
            self::stop();
        }
        if (sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'] ?? '')) !== 'POST'
            || !is_string($_POST['_wpnonce'] ?? null)
            || !wp_verify_nonce(sanitize_text_field(wp_unslash($_POST['_wpnonce'])), 'wprc_ai_revoke_' . $id)) {
            self::stop('This form has expired. Open it again from WordPress.');
        }
        if (!$this->revoke($id)) {
            self::stop('Could not disconnect this app. It may still have access. Disable direct connections and check database permissions.', 503);
        }
        self::back();
    }

    private static function review_url($id)
    {
        return add_query_arg(['action'=>'wprc_ai_review','id'=>$id], admin_url('admin-post.php'));
    }

    private function outcome($item, $status, $result = [])
    {
        // Report only the outcome and IDs, never the review text or proposal.
        $report = ['status'=>$status] + array_intersect_key($result, array_flip(['post_id','term_id','item_id']));
        if ($this->put('outcome', $item['id'], [
            'grant'=>$item['grant'], 'name'=>$item['name'], 'report'=>$report
        ], DAY_IN_SECONDS)) {
            $this->forget('processing', $item['id']);
        }
    }

    public function review()
    {
        nocache_headers();
        header('Referrer-Policy: no-referrer');
        header('X-Frame-Options: DENY');
        header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
        $method = sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'] ?? ''));
        $id = $method === 'GET' ? sanitize_text_field(wp_unslash($_GET['id'] ?? '')) : sanitize_text_field(wp_unslash($_POST['id'] ?? ''));
        if (!is_string($id) || !preg_match('/^[0-9a-f]{32}$/D', $id) || !$this->enabled()) {
            self::stop('This request is unavailable.', 404);
        }
        if ($method === 'GET' && !is_user_logged_in()) {
            wp_safe_redirect(wp_login_url(self::review_url($id)));
            exit;
        }
        if (get_current_user_id() !== $this->owner() || !current_user_can('manage_options')) {
            self::stop();
        }
        if (!in_array($method, ['GET','POST'], true)) {
            self::stop('Use the WordPress review form.', 405);
        }
        if ($method === 'POST') {
            if (sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'] ?? '')) !== 'POST'
                || !is_string($_POST['_wpnonce'] ?? null)
                || !wp_verify_nonce(sanitize_text_field(wp_unslash($_POST['_wpnonce'])), 'wprc_ai_review_' . $id)) {
                self::stop('This form has expired. Open it again from WordPress.');
            }
            if (!in_array($_POST['decision'] ?? null, ['approve','deny'], true)) {
                self::stop('Select approve or decline.', 400);
            }
            $decision = sanitize_text_field(wp_unslash($_POST['decision']));
        }
        // Consume before executing. Two tabs cannot approve the same proposal twice.
        $item = $method === 'GET' ? $this->get('pending', $id) : $this->take('pending', $id);
        if (!$item || !($grant = $this->grant($item['grant']))) {
            self::stop('This request has expired, was already reviewed or has been disconnected.', 410);
        }
        $name = $item['name'];
        $args = $item['args'];
        if ($method === 'POST' && $decision === 'deny') {
            $this->audit($grant, 'Declined', $name, $args);
            $this->outcome($item, 'declined');
            self::stop('Request declined. Nothing was changed.', 200);
        }
        $tool = $this->permitted($grant)[$name] ?? null;
        if (!$tool || is_wp_error($this->tools()->validate($name, $args))) {
            if ($method === 'POST') {
                $this->audit($grant, 'Unavailable', $name, $args);
                $this->outcome($item, 'unavailable');
            }
            self::stop('Access or the requested action has changed. Request a new review.', 409);
        }
        $preview = $this->tools()->preview($name, $args);
        if (is_wp_error($preview) || !hash_equals($item['digest'], hash('sha256', $preview))) {
            // Opening a review link must never consume or alter the proposal.
            if ($method === 'POST') {
                $this->audit($grant, 'Outdated', $name, $args);
                $this->outcome($item, 'outdated');
            }
            self::stop('The item has changed since the request. Ask for a new proposal.', 409);
        }
        if ($method === 'POST') {
            if (!$this->grant($grant['id']) || time() >= $item['expires']) {
                $this->outcome($item, 'unavailable');
                self::stop('This request has expired.', 410);
            }
            $this->audit($grant, 'Approved', $name, $args);
            try {
                $result = $this->tools()->execute($name, $args, $item['digest']);
            } catch (Throwable $e) {
                $result = new WP_Error('failed');
            }
            if (is_wp_error($result)) {
                $this->audit($grant, 'Failed', $name, $args);
                $info = $result->get_error_data();
                $this->outcome($item, 'failed', is_array($info) ? $info : []);
                self::stop('WordPress could not confirm completion. Check the site before trying again.', 409);
            }
            $this->audit($grant, 'Completed', $name, $args + (array) $result);
            $this->outcome($item, 'completed', $result);
            $link = !empty($result['post_id']) ? get_edit_post_link($result['post_id'], 'raw') : '';
            $html = '<p>Completed — '.esc_html(str_replace('_',' ', $name)).' on '.esc_html(home_url()).'.</p>';
            if ($link) {
                $html .= '<p><a href="'.esc_url($link).'">Open in the WordPress editor</a></p>';
            }
            $html .= '<p><a href="'.esc_url(admin_url('options-general.php?page=wprc-ai')).'">Back to AI connections</a></p>';
            wp_die(wp_kses_post($html), 'Change completed', ['response'=>200]);
        }
        header('Content-Type: text/html; charset=utf-8');
        ?>
        <!doctype html><html <?php language_attributes(); ?>><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1"><title>Review change</title>
        <style>body{max-width:720px;margin:5vh auto;padding:0 20px;font:17px/1.55 system-ui;color:#172337}pre{white-space:pre-wrap;overflow-wrap:anywhere;padding:20px;background:#f2f5fa;border:1px solid #d3ddeb}button{font:inherit;border:1px solid #174786;background:white;color:#174786;padding:9px 15px;border-radius:5px;cursor:pointer}button[value=approve]{background:#174786;color:white}
        /* Match the setup guide without loading resources on a private review. */
        html{background:#edf5ff}body{background:transparent;color:#102242}
        main{border-radius:18px;border:1px solid #cddcf4;background:white;box-shadow:0 12px 34px #1326520b}
        h1{font-size:clamp(25px,4vw,36px);line-height:1.14;letter-spacing:-.04em;overflow-wrap:anywhere}
        h1:before{display:block;content:"SUPERSITE MCP";letter-spacing:.08em;font-weight:800;font-size:13px;color:#064ce7;margin-bottom:14px}
        h1:after{display:block;content:"";width:74px;height:5px;background:#ff8700;border-radius:8px;margin-top:14px;transform:rotate(-2deg)}
        code,pre{overflow-wrap:anywhere;color:#193868;background:#eff5ff;border-radius:7px}
        button{color:#0144ca;font-weight:650;background:white;border:1px solid #235ada;border-radius:9px;min-height:44px}
        button[value=approve]{background:#064ce7;color:white}
        button:focus-visible,summary:focus-visible{outline:3px solid #e67300;outline-offset:3px}
        input{accent-color:#064ce7}th{color:#14294a}tr:hover{background:#f4f8ff}
        @media(max-width:520px){body{font-size:15px}table{font-size:14px}main{margin:0;padding:16px}th{overflow-wrap:anywhere}button{margin:5px 0}}
        body{margin:4vh auto;background:white;padding:clamp(18px,4vw,36px);border-radius:18px;box-shadow:0 12px 34px #1326520b}h2{overflow-wrap:anywhere}summary{cursor:pointer;color:#0046cc}</style></head>
        <body><p><?php echo esc_html($grant['label'].' · '.home_url()); ?></p>
        <h1><?php echo esc_html(ucfirst(str_replace('_', ' ', $name))); ?></h1>
        <p><?php echo esc_html($tool['description']); ?></p>
        <?php if (isset($args['text'], $args['title'])) : ?>
        <h2 dir="auto"><?php echo esc_html($args['title']); ?></h2>
        <pre dir="auto"><?php echo esc_html($args['text']); ?></pre>
        <?php if (isset($args['id'])) : ?>
        <p><strong>This replaces the title and full body of item #<?php echo (int)$args['id']; ?>.</strong></p>
        <?php endif; ?>
        <details><summary>Review exact WordPress blocks and current details</summary>
        <pre dir="auto"><?php echo esc_html($preview); ?></pre></details>
        <?php else : ?>
        <pre dir="auto"><?php echo esc_html($preview); ?></pre>
        <?php endif; ?>
        <p>Approval runs this action once. Expires at <?php echo esc_html(wp_date('H:i:s T', $item['expires'])); ?>.</p>
        <?php self::form('review', $id); ?>
        <button name="decision" value="deny">Decline</button>
        <button name="decision" value="approve">Approve and run</button>
        </form></body></html>
        <?php
        exit;
    }

    public function settings()
    {
        if (!self::administrator(get_current_user_id()) || ($this->owner() && $this->owner() !== get_current_user_id())) {
            self::stop();
        }
        $wprc_on = $this->enabled();
        require __DIR__ . '/admin-connections.php';
    }
}
