=== SuperSite MCP ===
Contributors: wpgeared
Tags: mcp, claude, codex, site management, automation
Requires at least: 6.6
Tested up to: 7.2
Requires PHP: 8.1
Stable tag: 2.9.6
License: MIT
License URI: https://opensource.org/license/mit

Manage WordPress with Claude or Codex. Build pages, update plugins and moderate comments. Review each proposed change before it runs.

== Description ==

Control your WordPress website by talking to Claude or Codex. SuperSite MCP connects a compatible AI app directly to your WordPress site using the Model Context Protocol (MCP). Tell your app what you want to do, review the proposed change in WordPress, and approve it when you are ready.

All 20 modules are free. You choose which modules your app can read and which changes it may request. Direct connections start switched off, and every change requires your approval in WordPress. No separate SuperSite MCP account, management dashboard or API key is needed for direct connections. Your AI provider may charge for access.

**Content and blog management**

* Find published posts and pages by title.
* Create draft posts and pages with editable headings and paragraph blocks.
* Replace the title and body of existing draft or published posts and pages. Approved edits to published content go live immediately; publishing a new draft requires a separate approval.
* List categories and tags with their post counts, or create a category or tag.
* Count approved comments and comments awaiting moderation, or move an approved comment back to moderation by ID.
* List classic navigation menus and add a published page to a selected menu.
* List recent images attached to public posts or pages and update an image's alternative text.

**Technical website maintenance**

* List installed plugins, active status and versions. Request activation or deactivation of an installed plugin.
* List installed themes and switch to an installed theme.
* Check available WordPress core, plugin and theme updates. Request one supported WordPress.org plugin or theme update at a time. Core updates can be checked, not installed through the direct AI connection.
* Check WordPress and PHP versions, server resource limits and the numbers of users and administrators.
* Count scheduled and overdue tasks, check object cache and detected page caches, and request a purge of supported page caches.
* Review blog reading settings, search engine visibility and comment defaults. Request a change to the number of posts per blog page.

**Security, diagnostics and backup**

* Count API audit log entries and entries in installed plugin or theme folders.
* Check database table count and storage size, and see backup counts and retention.
* Request a database backup after configuring a private backup location and encryption key.
* Check security score and counts of findings by severity, run a limited malware check and receive result counts, and check the latest Wordfence scan and open issue counts when Wordfence is available.

These are the direct AI tools exposed by the plugin. Sensitive modules provide limited summaries, not unrestricted access. Direct connections cannot edit server files, run SQL, expose user credentials, restore databases or install arbitrary code. Exact available tools depend on the permissions you enable and the connected WordPress account. An approval is not a substitute for a tested recovery backup before a sensitive change.

**Example requests**

* “Create a draft Services page with a heading and paragraph for each service.”
* “Which plugins need updates?”
* “Show me the recent images and help me improve their alt text.”
* “How many comments are waiting for moderation?”
* “Add the published Workshops page to my main menu.”
* “Check my WordPress and PHP versions and tell me if any scheduled tasks are overdue.”
* “Check the database size, security findings and available backups.”

**Choose access for each app**

The connection URL alone grants no access. Sign in to WordPress to approve a connection, then select the modules you want to share. Start with read access and enable changes only where needed. Disconnect an app at any time under Settings > AI connections.

**Optional advanced REST API**

The optional legacy REST API uses a separate key. It supports public post types with an editor and checks uploads against an allowlist of common images, audio, video and PDF files. It does not accept arbitrary CSS, JavaScript or PHP uploads. This gives trusted integrations direct access to enabled modules, including private data. The administrator assigned to the key must approve each change and backup download in Settings > SuperSite MCP. Existing keys need assignment after upgrading. Integrations must support the one-time approval retry described in direct-setup.txt. Leave this key empty for direct app connections. Remove unused keys. For details see direct-setup.txt.

== Installation ==

1. On a single WordPress site using HTTPS, WordPress 6.6 or newer and PHP 8.1 or newer, go to Plugins > Add New, search for “SuperSite MCP”, install and activate it. Use permalinks other than Plain. Exclude the plugin REST paths and OAuth discovery paths from caching; your host must forward Authorization headers to WordPress.
2. Go to Plugins > Guided setup for SuperSite MCP, or Settings > AI connections. Choose Claude or Codex and click Enable direct connections. Click Copy URL on the Connect step. The administrator who enables connections is the approver.
3. Start with read access. To allow change requests, open Settings > SuperSite MCP, enable Remote changes, tick Allow changes only for the modules you need, and save before connecting. Reconnect to grant changed permissions.
4. If using Claude: open Connectors > + Add. Add a custom connector named WordPress and paste the copied URL. Choose OAuth with automatic registration (DCR), then Add and Connect. Your HTTPS site must be reachable from Claude's servers; enable the connector in your chat if needed.
5. If using Codex: open Settings > MCP servers, add a Streamable HTTP server named wordpress, paste the URL, save and authenticate. Alternatively, use `codex mcp add wordpress --url YOUR_SERVER_URL` and, if needed, `codex mcp login wordpress`, replacing YOUR_SERVER_URL with the URL copied from WordPress.
6. After connecting your chosen app (you do not need both), sign in to your WordPress site, confirm the site and return address, select Read and (where appropriate) Request changes for the required modules, and click Allow selected access. Only approve a connection you initiated yourself. Return to the guide, select Check connections, and confirm the app in Connected apps.
7. Test your connection: with Plugins read access, ask “Which plugins are active?” For a safe first change, enable Content change access and ask “Create a draft page called Services. Wait for my review.”
8. Open the review link or go to Settings > AI connections. Review the exact change and choose Approve and run or Decline. Reviews expire after 10 minutes. After approval, ask your app to check the request status. Publishing a draft requires a separate request.
9. Manage or disconnect connected apps in Settings > AI connections. Connections expire after 30 days. For troubleshooting, check your site URL, HTTPS, permalink settings, and caching of OAuth/REST endpoints. See direct-setup.txt for the full setup and recovery instructions.

== Screenshots ==

1. Choose Claude or Codex in the guided setup.
2. Turn on direct connections from the WordPress account that will review requests.
3. Select the modules an app may use and which ones can accept change requests.
4. Review a proposed workshop page and approve or decline it before a draft is created.
5. See pending requests, check recent activity and disconnect an app.

== Frequently Asked Questions ==

= Do I need a separate account? =

You need an administrator account on your WordPress site and access to your chosen app. SuperSite MCP does not require its own account. Your app provider may charge for access.

= Does the app publish changes automatically? =

No. Opening a review link shows the request. Only the WordPress administrator who enabled connections can approve it. Publishing a new draft is a separate request. Approving an edit to an already published page changes that page immediately.

= What kind of site do I need? =

Use a single WordPress installation with HTTPS and permalinks other than Plain. Claude needs a site it can reach over the internet. If the app cannot connect, confirm that your host forwards Authorization headers and routes OAuth discovery and the plugin's REST requests to WordPress without caching them.

= Can I disconnect an app? =

Yes. Disconnect in Settings > AI connections. Access expires after 30 days. Disabling connections or deactivating the plugin clears app data. Deleting the plugin removes its local settings and tables. Privately stored backups are retained.

= What if I have a previous release? =

The directory release uses a new folder. Back up the site and deactivate the old standalone copy. Move its folder outside wp-content/plugins using your host's file manager. Using Delete in WordPress erases the saved settings. Remove any leftover emergency loader from the older version before activating SuperSite MCP. Check the module permissions and reconnect your apps. Never activate both versions at once.

= How do I protect backups and logs? =

Backups require a private WPRC_BACKUP_DIR outside the web root, PHP Sodium and a unique WPRC_BACKUP_KEY. See direct-setup.txt for recovery. Older copies remain unencrypted. They can contain all site secrets. Keep an independent recovery copy. Restore only trusted dumps made by this plugin on the same site. Database exports use a read-only snapshot for InnoDB. Pause changes during file backups and for other database engines, or use a host snapshot. Recovery replaces database tables, disconnects apps and pauses API key access until reassigned. Older WordPress accounts and sessions may return. Review user access, invalidate old sessions and rotate affected credentials before reopening the site. Complex schemas such as foreign keys or partitions may not be supported. Check older backups before relying on them. Diagnostic log reads require an explicit WP_REMOTE_CONTROL_ALLOW_LOG_READS setting in wp-config.php. Never share logs publicly.

== External services and privacy ==

No analytics or vendor dashboard is required. Direct connections are optional and require access to a compatible client. That client may require its own account or subscription. When you connect, the app receives the site address, permission and authorization responses, and results for requested tools. Results can include titles, URLs, system details, item identifiers and activity summaries. The app also receives links for your review and request outcomes. Check the provider's terms before granting access. WPGeared is independent of Anthropic and OpenAI. Your WordPress password stays on your site.

* Claude (Anthropic) connects to use the tools you select. When you approve sign-in, your browser returns a short-lived authorization code and the connection state to https://claude.ai/api/mcp/auth_callback or https://claude.com/api/mcp/auth_callback. Claude exchanges the code for tokens and receives the permitted results when you request a tool. [Terms](https://www.anthropic.com/legal/consumer-terms) and [privacy](https://www.anthropic.com/legal/privacy).
* Codex (OpenAI) uses the same tools. After sign-in, the browser returns the code and state to the local callback on your computer. The client exchanges the code for tokens. Tool results may be sent to OpenAI as part of your conversation, depending on your client and settings. [Terms](https://openai.com/policies/terms-of-use/) and [privacy](https://openai.com/policies/privacy-policy/).
* Other compatible local clients follow their own terms and privacy policies.

On request, core file checks contact api.wordpress.org with the WordPress version and locale for checksums. Update checks use WordPress APIs and may send the site URL, installed versions, language and plugin or theme inventory to WordPress.org or update providers configured on your site. Approved downloads contact WordPress.org. See the [WordPress software license](https://wordpress.org/about/license/) and [WordPress.org privacy policy](https://wordpress.org/about/privacy/). Security checks can request the configured uploads URL, including an external media host, which receives the request path and server IP. Wordfence results are read locally when available.

= Data stored on your site =

WordPress stores connection permissions, hashed credentials, proposals and activity. Pending proposals expire after 10 minutes, outcomes after one day and the app activity view after 30 days. Client registration records may last 180 days. Scheduled cleanup removes expired records. API key reviews store request details, excluding file bytes, scheduled task arguments and passwords, for up to ten minutes of use. Scheduled cleanup removes expired reviews. Legacy API logs store IP address, method, route, time, duration and status. Approval entries include the deciding administrator’s user ID. The same log keeps security events independently of the connection store, including repeated failed credentials, a connection reference, owner and target IDs, action and outcome. No message contents or tokens are included in those events. Old logs are pruned during use after 90 days. Administrators can clear them in settings.

== Changelog ==

= 2.9.6 =
* Validates connection requests and permissions before processing.
* Reports database and cache failures, separates private events from API counts and improves backup handling.
* Keeps the same 20 modules and owner approvals.

= 2.9.5 =
* Pauses key access on upgrade to 2.9.5 and on deactivation. Assignments expire after 90 days.
* Adds an emergency stop, security history and repeated authentication failure notices.
* Encrypts new backups. Set a per-site WPRC_BACKUP_KEY before creating or restoring backups.

= 2.9.4 =
* Uses WordPress filesystem paths for sites with custom content and plugin folders.
* Loads only the WordPress administration files needed for updates.

= 2.9.3 =
* Renames the plugin to SuperSite MCP. All 20 modules remain free.

= 2.9.2 =
* Pauses key access after a database restore or a change to the key or owner credentials.
* Limits rate resets to the caller and hides scheduled task arguments from approval records.
* Keeps unfinished database backups out of the list and checks the server web root when available.
* Shows when an approved app request is being processed.

= 2.9.1 =
* Adds individual approval for changes and backup downloads requested with an API key.
* Checks app permissions, sign-in requests and uploaded media. Uses the configured WordPress REST address.
* Clarifies what connected apps receive and keeps notices on relevant screens.

= 2.9.0 =
* Adds illustrated setup and direct app instructions.
* Requires explicit permission for changes, filters remote markup and restricts remote access to single sites over HTTPS.
* Improves backup checks and disconnects apps after database recovery.

= 2.8.0 =
* Added direct app connections and owner approval.

= 2.7.0 =
* Added read-only Wordfence results.
