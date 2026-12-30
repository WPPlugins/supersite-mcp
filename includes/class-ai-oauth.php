<?php
/**
 * Direct, single-site MCP authorization for public OAuth clients.
 * No dashboard service, legacy API key or WordPress password enters the exchange.
 */
defined('ABSPATH') || exit;

final class WPRC_AI_OAuth
{
    private $ai;
    private const PATH = '/wp-remote-control/oauth/';
    private const SCOPES = array('mcp', 'offline_access');
    private const GRANTS = array('authorization_code', 'refresh_token');
    private const CLAUDE = array(
        'https://claude.ai/api/mcp/auth_callback',
        'https://claude.com/api/mcp/auth_callback',
    );

    public function __construct(WPRC_AI $ai)
    {
        $this->ai = $ai;
        // Before rest_api_loaded(). Browser consent uses admin-post so REST cookie
        // authentication cannot discard the signed-in owner's WordPress session.
        add_action('parse_request', array($this, 'route'), -110);
        add_action('admin_post_wprc_ai_authorize', array($this, 'consent'));
        add_action('admin_post_nopriv_wprc_ai_authorize', array($this, 'consent'));
    }

    private static function b64($bytes)
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    private static function random()
    {
        return self::b64(random_bytes(32));
    }

    private static function opaque($value)
    {
        return is_string($value) && preg_match('/^[a-zA-Z0-9_-]{43}$/D', $value);
    }

    private static function private_headers($redirect = '')
    {
        nocache_headers();
        header('Cache-Control: no-store, private');
        header('X-Content-Type-Options: nosniff');
        header('Referrer-Policy: no-referrer');
        header('X-Robots-Tag: noindex, nofollow');
        header('X-Frame-Options: DENY');
        header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'" . ($redirect ? ' ' . $redirect : ''));
    }

    private static function respond($payload, $status = 200)
    {
        status_header($status);
        header('Content-Type: application/json; charset=utf-8');
        echo wp_json_encode($payload, JSON_UNESCAPED_SLASHES);
        exit;
    }

    private static function fail($error = 'invalid_request', $status = 400)
    {
        if (in_array($error, ['invalid_client', 'invalid_grant'], true)) {
            WPRC_Security_Events::denied('oauth');
        }
        self::respond(array('error' => $error), $status);
    }

    private function resource_metadata()
    {
        // RFC 9728 inserts the metadata prefix between the host and resource path.
        $url = $this->ai->url();
        $path = wp_parse_url($url, PHP_URL_PATH);
        return substr($url, 0, -strlen($path)) . '/.well-known/oauth-protected-resource' . $path;
    }

    public function challenge()
    {
        return 'Bearer resource_metadata="' . $this->resource_metadata() . '", scope="mcp"';
    }

    private function metadata($resource)
    {
        $issuer = untrailingslashit(home_url());
        if ($resource) {
            self::respond(array(
                'resource' => $this->ai->url(),
                'authorization_servers' => array($issuer),
                'scopes_supported' => self::SCOPES,
                'bearer_methods_supported' => array('header'),
            ));
        }
        self::respond(array(
            'issuer' => $issuer,
            'authorization_endpoint' => rest_url(self::PATH . 'authorize'),
            'registration_endpoint' => rest_url(self::PATH . 'register'),
            'token_endpoint' => rest_url(self::PATH . 'token'),
            'revocation_endpoint' => rest_url(self::PATH . 'revoke'),
            'token_endpoint_auth_methods_supported' => array('none'),
            'revocation_endpoint_auth_methods_supported' => array('none'),
            'authorization_response_iss_parameter_supported' => true,
            'response_types_supported' => array('code'),
            'grant_types_supported' => self::GRANTS,
            'scopes_supported' => self::SCOPES,
            'code_challenge_methods_supported' => array('S256'),
        ));
    }

    public function route()
    {
        $path = WPRC_AI::request_path();
        if (strpos($path, '/.well-known/') === false && strpos($path, self::PATH) === false) {
            return;
        }
        $root = untrailingslashit((string) wp_parse_url(home_url(), PHP_URL_PATH));
        $resource = wp_parse_url($this->ai->url(), PHP_URL_PATH);
        $op = null;
        foreach (array('oauth-protected-resource', 'oauth-authorization-server') as $kind) {
            $well = '/.well-known/' . $kind;
            if (in_array($path, array($well, $well . $root, $well . $resource, $root . $well, $root . $well . substr($resource, strlen($root))), true)) {
                $op = $kind;
            }
        }
        foreach (array('authorize', 'register', 'token', 'revoke') as $action) {
            if (strpos($path, self::PATH) !== false && $path === wp_parse_url(rest_url(self::PATH . $action), PHP_URL_PATH)) {
                $op = $action;
            }
        }
        // Leave other OAuth providers alone while this feature is off.
        if (!$op || (!$this->ai->owner() && strpos($op, 'oauth-') === 0)) {
            return;
        }
        self::private_headers();
        if (!$this->ai->enabled()) {
            self::fail('not_found', 404);
        }
        $method = sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'] ?? ''));
        $read = in_array($op, array('authorize', 'oauth-protected-resource', 'oauth-authorization-server'), true);
        if ($method !== ($read ? 'GET' : 'POST')) {
            self::fail('method_not_allowed', 405);
        }
        if ($read && $op !== 'authorize') {
            $this->metadata($op === 'oauth-protected-resource');
        }
        if (!$this->ai->limit('oauth' . $op, $op === 'token' ? 90 : 30, 60)) {
            self::fail('temporarily_unavailable', 429);
        }
        if ($op === 'authorize') {
            // The raw query preserves duplicate keys and encoded values that PHP
            // would collapse. Validate before storing or forwarding any fields.
            $query = filter_var(wp_unslash($_SERVER['QUERY_STRING'] ?? ''), FILTER_VALIDATE_REGEXP, [
                'options'=>['regexp'=>'/^[^\\x00-\\x20\\x7f#]{1,8192}$/D'],
            ]);
            if ($query === false) {
                self::fail();
            }
            $this->authorize(self::parameters($query));
        }
        $body = file_get_contents('php://input', false, null, 0, 8193);
        if (!$body || strlen($body) > 8192) {
            self::fail();
        }
        $type = strtolower(trim(explode(';', sanitize_text_field(wp_unslash($_SERVER['CONTENT_TYPE'] ?? '')))[0]));
        if ($op === 'register' && $type === 'application/json') {
            $this->register($body);
        }
        if ($op === 'register' || $type !== 'application/x-www-form-urlencoded') {
            self::fail('invalid_request', 415);
        }
        $args = self::parameters($body);
        if ($op === 'revoke') {
            $this->revoke($args);
        }
        $this->exchange($args);
    }

    // Reject duplicate parameters instead of PHP's last-value-wins parsing.
    private static function parameters($raw)
    {
        // Do not run sanitize_text_field on an encoded form. It removes percent
        // escapes and can change OAuth secrets, callback URLs and state.
        if (!is_string($raw) || $raw === '' || strlen($raw) > 8192
            || preg_match('/%(?![a-fA-F0-9]{2})/', $raw)) {
            self::fail();
        }
        $args = array();
        foreach (explode('&', $raw) as $pair) {
            $kv = explode('=', $pair, 2);
            $key = urldecode($kv[0]);
            if (count($kv) !== 2 || !preg_match('/^[a-zA-Z0-9._-]+$/D', $key) || isset($args[$key])) {
                self::fail();
            }
            $value = urldecode($kv[1]);
            if (preg_match('/[\x00-\x1f\x7f]/u', $value) !== 0) {
                self::fail();
            }
            $args[$key] = $value;
        }
        return $args;
    }

    private static function callback($url)
    {
        return is_string($url) && (in_array($url, self::CLAUDE, true)
            || (preg_match('~^http://(?:localhost|127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})/callback$~D', $url, $m)
            && (int) $m[1] <= 65535));
    }

    private function register($body)
    {
        // Keep JSON objects and lists distinct. Persist only pinned callbacks.
        $metadata = json_decode($body, false, 8);
        if (!is_object($metadata) || json_last_error() !== JSON_ERROR_NONE) {
            self::fail('invalid_client_metadata');
        }
        $uris = $metadata->redirect_uris ?? null;
        if (!is_array($uris) || !isset($uris[0]) || count($uris) > 4 || array_values($uris) !== $uris) {
            self::fail('invalid_redirect_uri');
        }
        foreach ($uris as $uri) {
            if (!self::callback($uri) || in_array($uri, self::CLAUDE, true) !== in_array($uris[0], self::CLAUDE, true)) {
                self::fail('invalid_redirect_uri');
            }
        }
        if (property_exists($metadata, 'token_endpoint_auth_method') && $metadata->token_endpoint_auth_method !== 'none') {
            self::fail('invalid_client_metadata');
        }
        foreach (array('response_types' => array('code'), 'grant_types' => self::GRANTS) as $field => $allowed) {
            if (!property_exists($metadata, $field)) {
                continue;
            }
            $values = $metadata->$field;
            if (!is_array($values) || !$values || array_filter($values, 'is_string') !== $values
                || array_diff($values, $allowed) || !in_array($allowed[0], $values, true)) {
                self::fail('invalid_client_metadata');
            }
        }
        // Bound persistent registration rows separately from the burst limit.
        if (!$this->ai->limit('clientdaily', 120, DAY_IN_SECONDS)) {
            self::fail('temporarily_unavailable', 429);
        }
        $id = self::random();
        if (!$this->ai->put('client', $id, array('redirects' => $uris), 180 * DAY_IN_SECONDS)) {
            self::fail('server_error', 503);
        }
        self::respond(array(
            'client_id' => $id, 'redirect_uris' => $uris, 'token_endpoint_auth_method' => 'none',
            'response_types' => array('code'), 'grant_types' => self::GRANTS,
        ), 201);
    }

    private function authorize($args)
    {
        $client_id = $args['client_id'] ?? '';
        $redirect = $args['redirect_uri'] ?? '';
        $client = self::opaque($client_id) ? $this->ai->get('client', $client_id) : false;
        if (!$client || !self::callback($redirect) || !in_array($redirect, $client['redirects'], true)) {
            self::fail('invalid_client');
        }
        $scope = $args['scope'] ?? 'mcp';
        if (array_diff(explode(' ', $scope), self::SCOPES) || !in_array('mcp', explode(' ', $scope), true)) {
            self::fail('invalid_scope');
        }
        if (($args['response_type'] ?? '') !== 'code' || ($args['code_challenge_method'] ?? '') !== 'S256'
            || !self::opaque($args['code_challenge'] ?? null)
            || ($args['resource'] ?? $this->ai->url()) !== $this->ai->url()
            || strlen($args['state'] ?? '') > 1024 || isset($args['request']) || isset($args['request_uri'])) {
            self::fail();
        }
        $ticket = self::random();
        $pending = array(
            'client' => $client_id, 'redirect' => $redirect, 'resource' => $this->ai->url(),
            'owner' => $this->ai->owner(), 'challenge' => $args['code_challenge'],
            'scope' => $scope, 'state' => $args['state'] ?? '',
        );
        if (!$this->ai->put('consent', $ticket, $pending, 600)) {
            self::fail('server_error', 503);
        }
        wp_safe_redirect(add_query_arg(array('action' => 'wprc_ai_authorize', 'ticket' => $ticket), admin_url('admin-post.php')), 303);
        exit;
    }

    public function consent()
    {
        self::private_headers();
        $method = sanitize_text_field(wp_unslash($_SERVER['REQUEST_METHOD'] ?? ''));
        $raw_ticket = $method === 'POST'
            ? sanitize_text_field(wp_unslash($_POST['ticket'] ?? ''))
            : sanitize_text_field(wp_unslash($_GET['ticket'] ?? ''));
        if (!self::opaque($raw_ticket) || !in_array($method, array('GET', 'POST'), true) || !$this->ai->enabled()) {
            self::fail();
        }
        $ticket = $raw_ticket;
        if ($method === 'GET' && !is_user_logged_in()) {
            $back = add_query_arg(array('action' => 'wprc_ai_authorize', 'ticket' => $ticket), admin_url('admin-post.php'));
            wp_safe_redirect(wp_login_url($back));
            exit;
        }
        $pending = $this->ai->get('consent', $ticket);
        if (!$pending || !current_user_can('manage_options') || get_current_user_id() !== $this->ai->owner()
            || $pending['owner'] !== get_current_user_id() || $pending['resource'] !== $this->ai->url()
            || !self::callback($pending['redirect'])) {
            wp_die('Only the administrator who enabled this connection can approve a current request. Start again from your app.', 'Connection unavailable', array('response' => 403));
        }
        $nonce = 'wprc_ai_authorize_' . $ticket;
        $groups = $this->ai->groups();
        $claude = in_array($pending['redirect'], self::CLAUDE, true);
        $label = $claude ? 'Claude' : 'Local app (Codex or compatible)';
        if ($method === 'POST') {
            $decision = sanitize_text_field(wp_unslash($_POST['decision'] ?? ''));
            if (!is_string($_POST['_wpnonce'] ?? null) || !wp_verify_nonce(sanitize_text_field(wp_unslash($_POST['_wpnonce'])), $nonce)
                || !in_array($decision, array('approve', 'deny'), true)) {
                self::fail('access_denied', 403);
            }
            if ($decision === 'approve') {
                // Reject a malformed choice instead of turning it into a different permission.
                $format = ['flags'=>FILTER_REQUIRE_ARRAY, 'options'=>['regexp'=>'/^[a-z0-9_-]{1,64}$/D']];
                $modules = filter_var(wp_unslash($_POST['modules'] ?? []), FILTER_VALIDATE_REGEXP, $format);
                $writes = filter_var(wp_unslash($_POST['writes'] ?? []), FILTER_VALIDATE_REGEXP, $format);
                if (!is_array($modules) || !is_array($writes) || !$modules
                    || !array_is_list($modules) || !array_is_list($writes)
                    || count($modules) > count($groups) || count($writes) > count($modules)
                    || array_filter($modules, 'is_string') !== $modules || array_filter($writes, 'is_string') !== $writes
                    || array_unique($modules) !== $modules || array_unique($writes) !== $writes
                    || array_diff($modules, array_keys($groups)) || array_diff($writes, $modules)
                    || array_filter($writes, array($this->ai, 'can_write')) !== $writes) {
                    wp_die('Select at least one module to read. To request changes, also select Read for that module.', 'Review permissions', array('response' => 400, 'back_link' => true));
                }
            }
            if (!$this->ai->take('consent', $ticket)) {
                self::fail('access_denied', 403);
            }
            $response = array('iss' => untrailingslashit(home_url()));
            if ($pending['state'] !== '') {
                $response['state'] = $pending['state'];
            }
            if ($decision === 'approve') {
                $response['code'] = self::random();
                $pending['label'] = $label;
                $pending['modules'] = $modules;
                $pending['writes'] = $writes;
                unset($pending['state']);
                if (!$this->ai->put('code', $response['code'], $pending, 90)) {
                    self::fail('server_error', 503);
                }
            } else {
                $response['error'] = 'access_denied';
            }
            // Only the exact pinned redirect URI from the validated request.
            if (!self::callback($pending['redirect'])) {
                self::fail('invalid_redirect_uri');
            }
            $allowed_host = wp_parse_url($pending['redirect'], PHP_URL_HOST);
            $allow_callback = static function ($hosts) use ($allowed_host) {
                $hosts[] = $allowed_host;
                return $hosts;
            };
            add_filter('allowed_redirect_hosts', $allow_callback);
            wp_safe_redirect($pending['redirect'] . '?' . http_build_query($response, '', '&', PHP_QUERY_RFC3986), 303);
            remove_filter('allowed_redirect_hosts', $allow_callback);
            exit;
        }
        // Chromium checks form-action on the POST's redirect as well as
        // the form itself. Include only the exact pinned return address.
        self::private_headers($pending['redirect']);
        header('Content-Type: text/html; charset=utf-8');
        ?>
        <!doctype html>
        <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Review WordPress access</title>
        <style>
        *{box-sizing:border-box}body{margin:0;background:#f0f0f1;color:#1d2327;font:16px/1.5 system-ui,sans-serif}
        main{max-width:43rem;margin:4vh auto;padding:clamp(16px,5vw,40px);background:white;border:1px solid #c3c4c7}
        h1{font-size:1.6rem;margin:0}code{overflow-wrap:anywhere}table{width:100%;border-collapse:collapse;margin:1em 0}
        th,td{padding:.6em .3em;border-bottom:1px solid #ddd;text-align:center}th:first-child{text-align:left}
        input{width:20px;height:20px;cursor:pointer}button{font:inherit;padding:.5em 1em;margin:.5em .2em 0 0;
        border-radius:4px;border:1px solid #135e96;color:#135e96;background:white;cursor:pointer}
        button[value=approve]{background:#135e96;color:white}strong{color:#8a2424}
        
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
        </style></head><body><main>
        <h1>Connect <?php echo esc_html($label); ?>?</h1>
        <p><code><?php echo esc_html(home_url()); ?></code></p>
        <p><strong>Only approve a connection you started yourself.</strong>
        <?php if (!$claude) : ?>Any local app can request this connection. Check the address shown by your app.<?php endif; ?></p>
        <p>Return address<br><code><?php echo esc_html($pending['redirect']); ?></code></p>
        <p>You give this app access as the site administrator for the tools you select.
        It can read private data from those modules. Each requested change needs your approval in WordPress.</p>
        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>">
        <input type="hidden" name="action" value="wprc_ai_authorize">
        <input type="hidden" name="ticket" value="<?php echo esc_attr($ticket); ?>">
        <?php wp_nonce_field($nonce, '_wpnonce', false); ?>
        <table><thead><tr><th>Module</th><th>Read</th><th>Request changes</th></tr></thead><tbody>
        <?php foreach ($groups as $slug => $name) : ?>
        <tr><th scope="row"><?php echo esc_html($name); ?></th>
        <td><input type="checkbox" name="modules[]" value="<?php echo esc_attr($slug); ?>" aria-label="Read <?php echo esc_attr($name); ?>"></td>
        <td><?php if ($this->ai->can_write($slug)) : ?>
        <input type="checkbox" name="writes[]" value="<?php echo esc_attr($slug); ?>" aria-label="Request changes to <?php echo esc_attr($name); ?>">
        <?php else : ?>—<?php endif; ?></td></tr>
        <?php endforeach; ?>
        </tbody></table>
        <p>Access lasts up to 30 days. You can disconnect the app in WordPress at any time.</p>
        <button name="decision" value="approve">Allow selected access</button>
        <button name="decision" value="deny">Deny</button>
        </form></main></body></html>
        <?php
        exit;
    }

    private function valid_grant($record)
    {
        if (!$record || $record['resource'] !== $this->ai->url()) {
            return false;
        }
        $grant = $this->ai->grant($record['grant']);
        return $grant && $grant['client'] === $record['client'] && $grant['owner'] === $this->ai->owner()
            && $grant['expires'] > time() ? $grant : false;
    }

    public function authenticate($bearer)
    {
        if (!self::opaque($bearer) || !$this->ai->enabled()) {
            return false;
        }
        $record = $this->ai->get('access', $bearer);
        // Refreshing also invalidates its paired access token immediately.
        return $this->valid_grant($record) && isset($record['generation'])
            && !$this->ai->get('spent', $record['generation'])
            && !$this->ai->storage_read_failed() ? $record['grant'] : false;
    }

    private function exchange($args)
    {
        $client = $args['client_id'] ?? '';
        if (!self::opaque($client)) {
            self::fail('invalid_client');
        }
        if (($args['resource'] ?? $this->ai->url()) !== $this->ai->url()) {
            self::fail('invalid_target');
        }
        $type = $args['grant_type'] ?? '';
        if ($type === 'authorization_code') {
            $code = $args['code'] ?? '';
            $verifier = $args['code_verifier'] ?? '';
            $request = self::opaque($code) ? $this->ai->get('code', $code) : false;
            if (!$request || $request['client'] !== $client || $request['owner'] !== $this->ai->owner()
                || $request['redirect'] !== ($args['redirect_uri'] ?? '') || $request['resource'] !== $this->ai->url()
                || !preg_match('/^[a-zA-Z0-9._~-]{43,128}$/D', $verifier)
                || !hash_equals($request['challenge'], self::b64(hash('sha256', $verifier, true)))
                || !$this->ai->take('code', $code)) {
                self::fail('invalid_grant');
            }
            $id = $this->ai->create_grant($client, $request['label'], $request['modules'], $request['writes']);
            if (!$id) {
                self::fail('access_denied', 403);
            }
            $record = array('grant' => $id, 'client' => $client, 'resource' => $request['resource'], 'scope' => $request['scope']);
            $grant = $this->valid_grant($record);
        } elseif ($type === 'refresh_token') {
            $token = $args['refresh_token'] ?? '';
            $record = self::opaque($token) ? $this->ai->get('refresh', $token) : false;
            if (!$record || $record['client'] !== $client || !($grant = $this->valid_grant($record))) {
                self::fail('invalid_grant');
            }
            if (isset($args['scope']) && $args['scope'] !== $record['scope']) {
                self::fail('invalid_scope');
            }
            // Atomic insert elects one claimant. Keep the old token hash so
            // reuse can revoke the entire grant, including any successor.
            if (!$this->ai->put('spent', hash('sha256', $token), array('used' => true), max(1, $grant['expires'] - time()))) {
                $this->ai->revoke($record['grant']);
                self::fail('invalid_grant');
            }
        } else {
            self::fail('unsupported_grant_type');
        }
        if (!$grant || ($remaining = $grant['expires'] - time()) <= 0) {
            self::fail('invalid_grant');
        }
        $ttl = min(900, $remaining);
        $access = self::random();
        $refresh = self::random();
        $paired = $record + array('generation' => hash('sha256', $refresh));
        if (!$this->ai->put('access', $access, $paired, $ttl) || !$this->ai->put('refresh', $refresh, $record, $remaining)) {
            $this->ai->revoke($record['grant']);
            self::fail('server_error', 503);
        }
        self::respond(array(
            'access_token' => $access, 'refresh_token' => $refresh, 'token_type' => 'Bearer',
            'expires_in' => $ttl, 'scope' => $record['scope'],
        ));
    }

    private function revoke($args)
    {
        if (!self::opaque($args['client_id'] ?? '') || !isset($args['token'])) {
            self::fail();
        }
        if (self::opaque($args['token'])) {
            foreach (array('access', 'refresh') as $type) {
                $record = $this->ai->get($type, $args['token']);
                $valid = $record && $record['client'] === $args['client_id'] && $this->valid_grant($record);
                if ($this->ai->storage_read_failed()) {
                    self::fail('server_error', 503);
                }
                if ($valid) {
                    if (!$this->ai->revoke($record['grant'])) {
                        self::fail('server_error', 503);
                    }
                    break;
                }
            }
        }
        status_header(200);
        exit;
    }
}
