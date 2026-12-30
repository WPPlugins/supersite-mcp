<?php defined('ABSPATH') || exit; ?>
<div class="wprc-bar">
    <div class="wprc-logo">
        <img width="22" height="30" src="<?php echo esc_url(plugins_url('assets/guide/mark.svg', WPRC_PLUGIN_FILE)); ?>" alt="">
        SuperSite MCP <span class="wprc-version">v<?php echo esc_html(WPRC_PLUGIN_VERSION); ?></span>
    </div>
    <nav aria-label="SuperSite MCP">
        <a <?php if ($wprc_section === 'connections') echo 'aria-current="page"'; ?> href="<?php echo esc_url(admin_url('options-general.php?page=wprc-ai')); ?>">AI connections</a>
        <a <?php if ($wprc_section === 'settings') echo 'aria-current="page"'; ?> href="<?php echo esc_url(admin_url('options-general.php?page=wp-remote-control')); ?>">Module settings</a>
    </nav>
</div>
