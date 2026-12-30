<?php
defined('ABSPATH') || exit;
// View only. Forms use the original handlers, owner checks and nonces.
$wprc_section = 'connections';
$wprc_art = plugins_url('assets/guide/', WPRC_PLUGIN_FILE);
$wprc_screen = admin_url('options-general.php?page=wprc-ai');
$wprc_permissions = admin_url('options-general.php?page=wp-remote-control#wprc-permissions');
$wprc_connections = $wprc_on ? $this->records('grant') : [];
$wprc_pending = $wprc_on ? $this->records('pending') : [];
$wprc_audit = $wprc_on ? $this->records('audit', 25) : [];
$wprc_ready = $this->supported();
$wprc_has_owner = (bool) $this->owner();
$wprc_checking = $wprc_on && isset($_GET['wprc_check']) && wp_verify_nonce(sanitize_text_field(wp_unslash($_GET['wprc_check'])), 'wprc_check');
$wprc_cli_url = $wprc_on ? $this->url() : '';
$wprc_cli_safe = preg_match('~^https?://[a-zA-Z0-9.\[\]:/_%-]+$~D', $wprc_cli_url);
?>
<div class="wrap wprc-settings wprc-connections">
    <?php require __DIR__ . '/admin-nav.php'; ?>
    <div class="wprc-page-heading">
        <h1>AI connections</h1>
        <span class="wprc-badge"><?php echo $wprc_on ? 'Direct connections enabled' : ($wprc_has_owner ? 'Setup needs attention' : 'Direct connections off'); ?></span>
        <?php if ($wprc_connections) : ?><a class="button button-primary" href="#setup" data-start>Connect another app</a><?php endif; ?>
    </div>
    <hr class="wp-header-end">
    <?php if ($wprc_checking && !$wprc_connections) : ?>
        <p class="wprc-caution" role="status" data-check-result>No app has connected yet. Finish sign-in in your app and approve access in WordPress, then check again.</p>
    <?php endif; ?>
    <?php if ($wprc_on && $wprc_pending) : ?>
        <section class="wprc-card wprc-pending">
            <h2>Waiting for review</h2>
            <?php $wprc_waiting = false; foreach ($wprc_pending as $wprc_item) :
                $wprc_grant = $this->grant($wprc_item['grant']);
                if (!$wprc_grant) continue;
                $wprc_waiting = true; ?>
                <p><a href="<?php echo esc_url(self::review_url($wprc_item['id'])); ?>"><?php echo esc_html($wprc_grant['label'].' — '.str_replace('_',' ',$wprc_item['name'])); ?></a> · expires <?php echo esc_html(wp_date('H:i:s T', $wprc_item['expires'])); ?></p>
            <?php endforeach; if (!$wprc_waiting) : ?><p>No pending requests.</p><?php endif; ?>
        </section>
    <?php endif; ?>
    <section id="setup" class="wprc-guide" aria-label="Guided setup" data-enabled="<?php echo $wprc_on ? '1' : '0'; ?>" data-connected="<?php echo $wprc_connections ? '1' : '0'; ?>" data-checking="<?php echo $wprc_checking ? '1' : '0'; ?>">
        <div class="wprc-steps" hidden>
            <?php foreach (['Choose app','Site access','Connect','Review'] as $wprc_index => $wprc_label) : ?>
                <span><b><?php echo esc_html($wprc_index + 1); ?></b><?php echo esc_html($wprc_label); ?></span>
            <?php endforeach; ?>
            <?php if ($wprc_connections) : ?><button type="button" class="button-link" data-close>Close guide</button><?php endif; ?>
        </div>
        <div class="wprc-scene" data-step="1">
            <div>
                <h2 tabindex="-1">Choose your <em>app.</em></h2>
                <p>Connect directly to this WordPress site. You decide what the app can read and approve every change it requests.</p>
                <div class="wprc-apps">
                    <?php foreach (['claude'=>'Claude','codex'=>'Codex'] as $wprc_client => $wprc_title) : ?>
                        <a class="wprc-app-choice" data-app="<?php echo esc_attr($wprc_client); ?>" href="#site-access">
                            <i aria-hidden="true" class="dashicons <?php echo $wprc_client === 'claude' ? 'dashicons-format-chat' : 'dashicons-editor-code'; ?>"></i>
                            <?php echo esc_html($wprc_title); ?><span aria-hidden="true">→</span>
                        </a>
                    <?php endforeach; ?>
                </div>
                <p class="wprc-small">Use your WordPress sign-in and your own Claude or Codex account. Your chosen app receives the results you allow. No dashboard key is needed.</p>
            </div>
            <img class="wprc-illustration" src="<?php echo esc_url($wprc_art.'modules.webp'); ?>" alt="">
        </div>
        <div class="wprc-scene" id="site-access" data-step="2">
            <div>
                <h2 tabindex="-1">Set up <em>site access.</em></h2>
                <?php if (!$wprc_ready) : ?>
                    <p class="wprc-caution">Direct connections need a single WordPress site with HTTPS and the same site and admin host. Local testing is supported on loopback only.</p>
                    <?php if (!get_option('permalink_structure')) : ?><p>Change <a href="<?php echo esc_url(admin_url('options-permalink.php')); ?>">Permalinks</a> from Plain to another format, then return here.</p><?php endif; ?>
                <?php else : ?>
                    <p><?php echo $wprc_on ? 'Direct connections are enabled.' : 'Enable direct connections to let this WordPress account review sign-ins and requests.'; ?> When you connect, the app uses your administrator permissions for the modules you select. It can read those results immediately. Each change needs your approval in WordPress.</p>
                    <p>Start with <strong>Read</strong> access. For edits, open <a href="<?php echo esc_url($wprc_permissions); ?>" target="_blank" rel="noopener">Module settings (new tab)</a>. Keep <strong>Allow changes</strong> checked only for the modules you need. Turn on <strong>Remote changes</strong> and save before connecting.</p>
                    <p class="wprc-caution">API keys are separate from app connections. Remove any keys you no longer use.</p>
                <?php endif; ?>
                <div class="wprc-actions">
                    <button type="button" class="button" data-to="1" hidden>Back</button>
                    <?php if ($wprc_on) : ?>
                        <button type="button" class="button button-primary" data-to="3" hidden>Continue</button>
                    <?php elseif (!$wprc_has_owner) : ?>
                        <?php self::form('enable', '1'); ?>
                            <button class="button button-primary" type="submit" data-enable <?php disabled(!$wprc_ready); ?>>Enable direct connections</button>
                        </form>
                    <?php endif; ?>
                </div>
            </div>
            <div class="wprc-illustration wprc-spot wprc-spot-security" aria-hidden="true"></div>
        </div>
        <?php if ($wprc_on) : ?>
        <div class="wprc-scene" data-step="3">
            <div>
                <h2 tabindex="-1">Connect <em data-client>your app</em></h2>
                <label class="wprc-label" for="wprc-url">Server URL</label>
                <div class="wprc-key-row">
                    <input type="text" readonly class="wprc-input" id="wprc-url" value="<?php echo esc_attr($this->url()); ?>">
                    <button type="button" class="button" data-copy="wprc-url" hidden>Copy URL</button>
                </div>
                <div data-instructions="claude">
                    <h3>Claude</h3>
                    <ol>
                        <li>Open <strong>Connectors → + Add → Add custom connector</strong>.</li>
                        <li>Name it <strong>WordPress</strong>, paste the server URL and select <strong>Continue</strong>.</li>
                        <li>Choose <strong>OAuth → Automatic registration (DCR)</strong>, then <strong>Add</strong> and <strong>Connect</strong>.</li>
                    </ol>
                    <p class="wprc-small">Claude must be able to reach your site over the internet using HTTPS.</p>
                </div>
                <div data-instructions="codex">
                    <h3>Codex</h3>
                    <ol>
                        <li>Open <strong>Settings → MCP servers</strong> and add a server.</li>
                        <li>Name it <strong>wordpress</strong> and select <strong>Streamable HTTP</strong>.</li>
                        <li>Paste the URL, save and sign in when prompted.</li>
                    </ol>
                    <details><summary>Using the Codex command line?</summary>
                        <p>Run this command in your terminal.<?php if (!$wprc_cli_safe) echo ' Replace YOUR_SERVER_URL with the URL above.'; ?></p>
                        <code id="wprc-command">codex mcp add wordpress --url <?php echo esc_html($wprc_cli_safe ? $wprc_cli_url : 'YOUR_SERVER_URL'); ?></code>
                        <button type="button" class="button" data-copy="wprc-command" hidden>Copy command</button>
                        <p>If you still need to sign in, run <code>codex mcp login wordpress</code>.</p>
                    </details>
                </div>
                <p class="wprc-feedback" aria-live="polite"></p>
                <div class="wprc-actions"><button type="button" class="button" data-to="2" hidden>Back</button>
                    <button type="button" class="button button-primary" data-to="4" hidden>Review access</button></div>
            </div>
            <div class="wprc-illustration wprc-spot wprc-spot-page" aria-hidden="true"></div>
        </div>
        <div class="wprc-scene" data-step="4">
            <div>
                <h2 tabindex="-1">Approve <em>access.</em></h2>
                <p>In the WordPress window opened by your app, check the site and return address. Only approve a sign-in you started.</p>
                <ol>
                    <li>Choose <strong>Read</strong> for each module you want to share.</li>
                    <li>For edits, also select <strong>Request changes</strong>. You review each change before it runs.</li>
                    <li>Choose <strong>Allow selected access</strong>, then return here.</li>
                </ol>
                <p class="wprc-small">With Plugin Management read access, try asking “Which plugins are active?”</p>
                <div class="wprc-actions">
                    <button type="button" class="button" data-to="3" hidden>Back</button>
                    <a class="button button-primary" href="<?php echo esc_url(add_query_arg('wprc_check',wp_create_nonce('wprc_check'),$wprc_screen)); ?>" data-check>Check connections</a>
                </div>
            </div>
            <img class="wprc-illustration" src="<?php echo esc_url($wprc_art.'approval.webp'); ?>" alt="">
        </div>
        <?php endif; ?>
    </section>
    <?php if ($wprc_on) : ?>
        <section class="wprc-card" id="wprc-apps">
            <h2>Connected apps</h2>
            <?php if (!$wprc_connections) : ?><p>No connected apps.</p><?php endif; ?>
            <?php foreach ($wprc_connections as $wprc_row) : ?>
                <?php self::form('revoke', $wprc_row['id']); ?>
                <div class="wprc-app-row">
                    <div>
                        <strong><?php echo esc_html($wprc_row['label']); ?></strong> · <?php echo esc_html(substr($wprc_row['id'],0,8)); ?> · expires <?php echo esc_html(wp_date('M j, Y H:i', $wprc_row['expires'])); ?>
                        <p>Read access — <?php echo esc_html(implode(', ', $wprc_row['modules'])); ?><br>Changes with review — <?php echo esc_html(implode(', ', $wprc_row['writes']) ?: 'None'); ?></p>
                    </div>
                    <?php submit_button('Disconnect','secondary','submit',false); ?>
                </div>
                </form>
            <?php endforeach; ?>
            <p class="wprc-small">Access lasts up to 30 days. Reconnect to grant more permissions. Disconnecting cancels pending requests for that app.</p>
        </section>
        <?php if (!$wprc_pending) : ?>
            <section class="wprc-card"><h2>Waiting for review</h2><p>No pending requests.</p></section>
        <?php endif; ?>
        <section class="wprc-card">
            <h2>Recent activity</h2>
            <?php if (!$wprc_audit) : ?><p>No activity yet.</p><?php else : ?>
                <div class="wprc-table"><table class="widefat striped"><thead><tr><th>Time</th><th>App</th><th>Action</th><th>Result</th></tr></thead><tbody>
                <?php foreach ($wprc_audit as $wprc_row) : ?>
                    <tr><td><?php echo esc_html(wp_date('M j, H:i:s', $wprc_row['time'])); ?></td><td><?php echo esc_html($wprc_row['app']); ?></td><td><?php echo esc_html(str_replace('_',' ',$wprc_row['tool'])); ?></td><td><?php echo esc_html($wprc_row['event']); ?></td></tr>
                <?php endforeach; ?>
                </tbody></table></div>
            <?php endif; ?>
        </section>
    <?php endif; ?>
    <?php if ($wprc_has_owner) : ?>
        <details class="wprc-card">
            <summary>Turn off direct connections</summary>
            <p>Turning this off disconnects all apps and removes pending requests and app details. Security events remain in Settings → SuperSite MCP.</p>
            <?php self::form('enable', '0'); ?>
                <button type="submit" class="button wprc-button-danger" >Turn off and disconnect all apps</button>
            </form>
        </details>
    <?php endif; ?>
</div>
