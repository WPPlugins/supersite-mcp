<?php
/**
 * SuperSite MCP - Wordfence scan results (read-only)
 *
 * Reports the outcome of Wordfence's most recent scan and its open findings
 * so they can be reviewed without opening wp-admin. It never starts, stops
 * or changes a scan, never ignores, repairs or deletes a finding and never
 * changes a Wordfence setting.
 *
 * Wordfence has no public API for scan results. Its own REST routes
 * (wordfence/v1/scan/...) only accept tokens from Wordfence Central, so they
 * are not used. Instead WPRC_Wordfence_Adapter reads the same records the
 * wp-admin Scan page reads, and only for Wordfence versions whose source has
 * been checked (see SUPPORTED_MIN / SUPPORTED_BELOW). Any other version is
 * reported as unsupported rather than guessed at.
 *
 * @package SuperSite MCP
 */

if (!defined('ABSPATH')) {
    exit;
}

class WPRC_Module_Wordfence
{
    const MAX_PER_PAGE = 50;
    const DEFAULT_PER_PAGE = 20;
    const MAX_PAGE = 1000;

    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/wordfence', array(
            'methods'  => 'GET',
            'callback' => array($this, 'get_scan_results'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/wordfence',
            'endpoint' => WPRC_Core_API::endpoint('wordfence'),
            'label' => 'Wordfence Scan Results',
            'description' => 'Read-only: the outcome of the most recent Wordfence scan and its open findings',
            'methods' => array('GET'),
            'auth_required' => true,
            'auth_type' => 'bearer'
        ));
    }

    public function get_scan_results($request)
    {
        $page = self::parse_positive_int($request->get_param('page'), 1, self::MAX_PAGE);
        $per_page = self::parse_positive_int($request->get_param('per_page'), self::DEFAULT_PER_PAGE, self::MAX_PER_PAGE);
        if ($page === null || $per_page === null) {
            return new WP_REST_Response(array(
                'success' => false,
                'error' => sprintf(
                    'page must be a whole number from 1 to %d and per_page from 1 to %d.',
                    self::MAX_PAGE,
                    self::MAX_PER_PAGE
                ),
            ), 400);
        }

        $adapter = new WPRC_Wordfence_Adapter();
        return new WP_REST_Response($adapter->report($page, $per_page), 200);
    }

    /**
     * A whole number within [1, $max], $default when the value is absent,
     * or null when it is anything else.
     */
    public static function parse_positive_int($value, $default, $max)
    {
        if ($value === null || $value === '') {
            return $default;
        }
        if (is_int($value)) {
            $value = (string) $value;
        }
        if (!is_string($value) || !preg_match('/^[0-9]{1,6}$/', $value)) {
            return null;
        }
        $number = (int) $value;
        return ($number >= 1 && $number <= $max) ? $number : null;
    }
}

/**
 * The only code in SuperSite MCP that knows how Wordfence stores scan
 * state. Verified against the Wordfence source of 8.2.2, 9.0.0, 9.0.1,
 * 9.0.2, 9.1.0 and 9.1.1 (identical in every part read here):
 *
 * - wfScanner::shared()->isRunning() / lastScanTime() / isEnabled()
 * - wfIssues::hasScanFailed() / lastScanStatusUpdate()
 * - wfIssues::shared()->getIssuesTable()
 * - wfConfig::get('lastScanCompleted'), get('wfKillRequested') and
 *   get_ser('scanStageStatuses')
 * - the wfIssues table columns id, time, lastUpdated, status, type,
 *   severity, shortMsg and data
 *
 * Everything else Wordfence keeps (the scan log, file contents, absolute
 * paths, visitor and login data, Wordfence Intelligence vulnerability feed
 * caches) is deliberately not read.
 */
class WPRC_Wordfence_Adapter
{
    const ADAPTER_VERSION = 1;
    const SUPPORTED_MIN = '8.2.2';
    // Exclusive: 9.2.0 and later need their source checked again first.
    const SUPPORTED_BELOW = '9.2.0';
    const VERIFIED_VERSIONS = '8.2.2, 9.0.0, 9.0.1, 9.0.2, 9.1.0, 9.1.1';
    const STALE_AFTER_DAYS = 7;

    const SEVERITY_CRITICAL = 100;
    const SEVERITY_HIGH = 75;
    const SEVERITY_MEDIUM = 50;
    const SEVERITY_LOW = 25;

    private static $categories = array(
        'file' => 'Malware or suspicious file',
        'knownfile' => 'Changed core, plugin or theme file',
        'coreUnknown' => 'Unknown file in WordPress core',
        'skippedPaths' => 'Scan coverage',
        'wfPluginVulnerable' => 'Vulnerable plugin',
        'wfPluginUpgrade' => 'Plugin update',
        'wfThemeUpgrade' => 'Theme update',
        'wfUpgrade' => 'WordPress update',
        'wfUpgradeError' => 'Update check',
        'wfPluginAbandoned' => 'Abandoned plugin',
        'wfPluginRemoved' => 'Plugin removed from WordPress.org',
        'easyPassword' => 'Weak password',
        'suspiciousAdminUsers' => 'Unknown administrator',
        'postBadURL' => 'Content safety',
        'postBadTitle' => 'Content safety',
        'commentBadURL' => 'Content safety',
        'optionBadURL' => 'Content safety',
        'database' => 'Content safety',
        'checkGSB' => 'Site reputation',
        'checkSpamIP' => 'Site reputation',
        'spamvertizeCheck' => 'Site reputation',
        'publiclyAccessible' => 'Publicly accessible file',
        'configReadable' => 'Publicly accessible file',
        'wpscan_directoryList' => 'Server configuration',
        'wpscan_fullPathDiscl' => 'Server configuration',
        'diskSpace' => 'Server configuration',
        'timelimit' => 'Scan coverage',
        'checkHowGetIPs' => 'Wordfence configuration',
        'wafStatus' => 'Wordfence configuration',
        'geoipSupport' => 'Wordfence configuration',
        'wfAssistantPresent' => 'Wordfence configuration',
        'wfLoginSecPresent' => 'Wordfence configuration',
    );

    private static $failure_labels = array(
        'general' => 'The scan stopped with an error.',
        'timeout' => 'The scan stopped responding and was interrupted.',
        'starttimeout' => 'The scan was requested but did not start.',
        'duration' => 'The scan reached its time limit before finishing.',
        'versionchange' => 'The scan stopped because WordPress was updated while it ran.',
        'forkfailed' => 'The scan could not continue between steps.',
        'callbackfailed' => 'Wordfence could not reach the site to run the scan.',
        'sslunavailable' => 'The scan could not contact Wordfence\'s servers.',
        'apifailed' => 'The scan could not contact Wordfence\'s servers.',
        'apiinvalid' => 'The scan could not contact Wordfence\'s servers.',
        'apierror' => 'The scan could not contact Wordfence\'s servers.',
        'stopped' => 'The most recent scan was stopped before it finished.',
        'unknown' => 'The most recent scan did not finish. Wordfence did not record why.',
    );

    private $notes = array();

    /**
     * The whole report. Never throws: an unexpected problem is reported as
     * state "unavailable" with reason "read_error".
     */
    public function report($page, $per_page)
    {
        $base = array(
            'success' => true,
            'module' => 'wordfence',
            'adapter_version' => self::ADAPTER_VERSION,
            'read_only' => true,
            'site' => $this->site_scope(),
            'wordfence' => null,
            'state' => 'unavailable',
            'reason' => null,
            'message' => '',
            'scan' => null,
            'results' => null,
            'notes' => array(),
            'generated_at' => gmdate('c'),
        );

        try {
            $environment = $this->environment();
            $base['wordfence'] = $environment['wordfence'];
            if ($environment['state'] !== null) {
                $base['state'] = $environment['state'];
                $base['reason'] = $environment['reason'];
                $base['message'] = $environment['message'];
                return $base;
            }

            if ($base['site']['multisite']) {
                $this->notes[] = 'This is a multisite network. Wordfence scans the whole network, so these results cover every site in it.';
            }
            $scan = $this->scan_status();
            $results = $this->results($page, $per_page);
            $base['scan'] = $scan;
            $base['results'] = $results;
            $base['state'] = $scan['state'];
            $base['reason'] = $scan['failure'] ? $scan['failure']['type'] : null;
            $base['message'] = $this->state_message($scan, $results);
        } catch (Throwable $error) {
            $base['state'] = 'unavailable';
            $base['reason'] = 'read_error';
            $base['message'] = 'Wordfence\'s scan records could not be read. Check Wordfence > Scan in wp-admin.';
            $base['scan'] = null;
            $base['results'] = null;
            // The exception text can hold server paths, so it is not returned.
        }

        $base['notes'] = array_values(array_unique($this->notes));
        return $base;
    }

    // ===== ENVIRONMENT =====

    private function site_scope()
    {
        $multisite = function_exists('is_multisite') && is_multisite();
        return array(
            'home_url' => home_url('/'),
            'multisite' => $multisite,
            // Wordfence keeps one set of results for a whole network.
            'network_wide' => $multisite,
        );
    }

    /**
     * state is null when the scan records can be read; otherwise the
     * unavailable/unsupported state to report.
     */
    private function environment()
    {
        $info = array('wordfence' => null, 'state' => null, 'reason' => null, 'message' => '');

        if (!defined('WORDFENCE_VERSION')) {
            $installed = $this->installed_wordfence();
            $info['state'] = 'unavailable';
            if ($installed === null) {
                $info['reason'] = 'not_installed';
                $info['message'] = 'Wordfence is not installed on this site.';
            } else {
                $info['wordfence'] = array('version' => $installed, 'active' => false);
                $info['reason'] = 'inactive';
                $info['message'] = 'Wordfence is installed but not active, so it is not scanning this site.';
            }
            return $info;
        }

        $version = (string) WORDFENCE_VERSION;
        $supported = $this->version_supported($version);
        $info['wordfence'] = array(
            'version' => self::clean_version($version),
            'active' => true,
            'supported' => $supported,
            'verified_versions' => self::VERIFIED_VERSIONS,
        );

        if (!$supported) {
            $info['state'] = 'unsupported';
            $info['reason'] = 'version_unsupported';
            $info['message'] = sprintf(
                'Wordfence %s has not been checked with this integration (checked: %s). Results are not read until it is.',
                self::clean_version($version),
                self::VERIFIED_VERSIONS
            );
            return $info;
        }

        if (function_exists('is_multisite') && is_multisite() && !is_main_site()) {
            $info['state'] = 'unsupported';
            $info['reason'] = 'multisite_subsite';
            $info['message'] = 'On a multisite network Wordfence keeps one set of results for every site. They are only reported through the network\'s main site, so they are not shown as this site\'s results.';
            return $info;
        }

        foreach (array('wfConfig', 'wfIssues', 'wfScanner') as $class) {
            if (!class_exists($class, false)) {
                $info['state'] = 'unavailable';
                $info['reason'] = 'classes_missing';
                $info['message'] = 'Wordfence is active but its scanner did not load on this request.';
                return $info;
            }
        }
        $methods = array(
            array('wfConfig', 'get'), array('wfConfig', 'get_ser'),
            array('wfIssues', 'hasScanFailed'), array('wfIssues', 'lastScanStatusUpdate'),
            array('wfIssues', 'shared'), array('wfIssues', 'getIssuesTable'),
            array('wfScanner', 'shared'), array('wfScanner', 'isRunning'),
            array('wfScanner', 'lastScanTime'), array('wfScanner', 'isEnabled'),
        );
        foreach ($methods as $method) {
            if (!method_exists($method[0], $method[1])) {
                $info['state'] = 'unsupported';
                $info['reason'] = 'interface_changed';
                $info['message'] = 'This Wordfence installation does not match the checked version, so its results are not read.';
                return $info;
            }
        }

        return $info;
    }

    public function version_supported($version)
    {
        return is_string($version)
            && preg_match('/^[0-9]+\.[0-9]+\.[0-9]+$/', $version)
            && version_compare($version, self::SUPPORTED_MIN, '>=')
            && version_compare($version, self::SUPPORTED_BELOW, '<');
    }

    /**
     * The version of an installed but inactive Wordfence, or null.
     */
    private function installed_wordfence()
    {
        if (!function_exists('get_plugins')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        foreach (get_plugins() as $file => $plugin) {
            if ($file === 'wordfence/wordfence.php'
                || (isset($plugin['Name']) && $plugin['Name'] === 'Wordfence Security')) {
                return self::clean_version(isset($plugin['Version']) ? $plugin['Version'] : '');
            }
        }
        return null;
    }

    // ===== SCAN STATUS =====

    private function scan_status()
    {
        $scanner = wfScanner::shared();
        $running = (bool) $scanner->isRunning();
        $failure_type = wfIssues::hasScanFailed();
        $last_completed = wfConfig::get('lastScanCompleted', '');
        $last_scan_time = self::to_timestamp($scanner->lastScanTime());
        $last_status_update = self::to_timestamp(wfIssues::lastScanStatusUpdate());

        $state = 'completed';
        $stalled = false;
        $failure = null;

        if ($running) {
            // A running scan that has stopped reporting is how Wordfence
            // detects an interrupted scan.
            if ($failure_type === 'timeout') {
                $state = 'failed';
                $stalled = true;
                $failure = 'timeout';
            } else {
                $state = 'running';
            }
        } elseif (is_string($failure_type) && $failure_type !== '') {
            $state = 'failed';
            $failure = $failure_type;
        } elseif ((int) wfConfig::get('wfKillRequested', 0) > 0) {
            // Stop sets this and every new scan start clears it, while
            // lastScanCompleted keeps the "ok" of the scan before.
            $state = 'failed';
            $failure = 'stopped';
        } elseif ($last_completed === 'ok') {
            $state = 'completed';
        } elseif ($last_completed === false || $last_completed === '' || $last_completed === null) {
            $state = $last_scan_time === null ? 'never_scanned' : 'failed';
            $failure = $state === 'failed' ? 'unknown' : null;
        } else {
            // Wordfence stores the error text here when a scan fails; the
            // text itself is not returned (it can name server paths).
            $state = 'failed';
            $failure = 'unknown';
        }

        $stale = false;
        if ($state === 'completed' && $last_scan_time !== null) {
            $stale = (time() - $last_scan_time) > self::STALE_AFTER_DAYS * DAY_IN_SECONDS;
        }

        if ($state === 'running') {
            $this->notes[] = 'A scan is running. A full scan clears the open findings when it starts and adds them back as it goes, so this list can be incomplete until it finishes.';
        }
        if ($state === 'failed') {
            $this->notes[] = 'The findings below are what Wordfence has stored now. Because the scan did not finish, they may be incomplete or come from an earlier scan.';
        }
        $full_scan_unfinished = $state === 'completed' && $this->full_scan_left_unfinished();
        if ($full_scan_unfinished) {
            $this->notes[] = 'The latest scan completed, but the last full scan did not finish all of its checks, so some kinds of finding may be missing.';
        }
        if (!$scanner->isEnabled()) {
            $this->notes[] = 'Scheduled scans are switched off in Wordfence, so results only change when someone runs a scan.';
        }

        return array(
            'state' => $state,
            'running' => $state === 'running',
            'stalled' => $stalled,
            'last_scan_end' => self::iso($last_scan_time),
            // Wordfence records this time when a scan completes and when
            // some failures end one, so after a failure it may belong to the
            // failed scan or an earlier one.
            'last_scan_end_status' => $last_scan_time === null ? null
                : ($state === 'completed' ? 'completed' : ($state === 'running' ? 'earlier_scan' : 'unknown')),
            'last_status_update' => self::iso($last_status_update),
            'failure' => $failure === null ? null : array(
                'type' => isset(self::$failure_labels[$failure]) ? $failure : 'unknown',
                'label' => isset(self::$failure_labels[$failure]) ? self::$failure_labels[$failure] : self::$failure_labels['unknown'],
            ),
            'full_scan_unfinished' => $full_scan_unfinished,
            'stale' => $stale,
            'stale_after_days' => self::STALE_AFTER_DAYS,
            'scheduled_scans_enabled' => (bool) $scanner->isEnabled(),
        );
    }

    /**
     * True when the last full scan reset Wordfence's stage list and did not
     * complete every stage (for example it failed, and a quick scan, which
     * never touches the stages, completed after it). A caution only: it adds
     * a note and stops the dashboard saying no findings were reported.
     */
    private function full_scan_left_unfinished()
    {
        $stages = wfConfig::get_ser('scanStageStatuses', array(), false);
        if (!is_array($stages) || empty($stages)) {
            return false;
        }
        foreach ($stages as $stage) {
            $status = is_array($stage) && isset($stage['status']) ? $stage['status'] : null;
            if (in_array($status, array('pending', 'running', 'running-warning'), true)) {
                return true;
            }
        }
        return false;
    }

    // ===== RESULTS =====

    private function results($page, $per_page)
    {
        global $wpdb;

        $table = wfIssues::shared()->getIssuesTable();
        if (!is_string($table) || !preg_match('/^[A-Za-z0-9_]+$/', $table)) {
            throw new RuntimeException('Unexpected Wordfence issues table name');
        }

        // The aggregate and paged reads together check every required column,
        // even for an empty result. Do not expose database errors on the wire.
        $previous = $wpdb->suppress_errors(true);
        try {
            return $this->read_issues($table, $page, $per_page);
        } finally {
            $wpdb->suppress_errors($previous);
        }
    }

    private function read_issues($table, $page, $per_page)
    {
        global $wpdb;
        $by_severity = $wpdb->get_results(
            $wpdb->prepare("SELECT status, severity, COUNT(*) AS c FROM %i WHERE status IN ('new','ignoreP','ignoreC') GROUP BY status, severity", $table),
            ARRAY_A
        );
        if ($wpdb->last_error !== '' || !is_array($by_severity)) {
            throw new RuntimeException('Wordfence issue count unavailable');
        }
        $counts = array('critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0);
        $total = 0;
        $ignored = 0;
        foreach ((array) $by_severity as $row) {
            $n = isset($row['c']) ? (int) $row['c'] : 0;
            if ($row['status'] !== 'new') {
                $ignored += $n;
                continue;
            }
            $counts[self::severity_key(isset($row['severity']) ? $row['severity'] : 0)] += $n;
            $total += $n;
        }
        // Preserve wfIssues::getIssues() priority within each severity.
        $offset = ($page - 1) * $per_page;
        $rows = $wpdb->get_results(
            $wpdb->prepare(
                "SELECT id, time, lastUpdated, type, severity, shortMsg, data FROM %i
                 WHERE status = 'new'
                 ORDER BY severity DESC, CASE type
                     WHEN 'file' THEN 0 WHEN 'checkGSB' THEN 1 WHEN 'checkSpamIP' THEN 2
                     WHEN 'commentBadURL' THEN 3 WHEN 'knownfile' THEN 4 WHEN 'optionBadURL' THEN 5
                     WHEN 'postBadTitle' THEN 6 WHEN 'postBadURL' THEN 7
                     WHEN 'spamvertizeCheck' THEN 8 WHEN 'suspiciousAdminUsers' THEN 9
                     ELSE 999 END ASC, type ASC, time DESC, id DESC
                 LIMIT %d, %d",
                $table,
                $offset,
                $per_page
            ),
            ARRAY_A
        );

        if ($wpdb->last_error !== '' || !is_array($rows)) {
            throw new RuntimeException('Wordfence findings unavailable');
        }
        $findings = array();
        $malformed = 0;
        foreach ((array) $rows as $row) {
            $finding = $this->finding($row);
            if ($finding['incomplete']) {
                $malformed++;
            }
            $findings[] = $finding;
        }
        if ($malformed > 0) {
            $this->notes[] = sprintf(
                '%d finding%s on this page could not be read in full and %s shown with the details that could be read.',
                $malformed,
                $malformed === 1 ? '' : 's',
                $malformed === 1 ? 'is' : 'are'
            );
        }

        return array(
            'readable' => true,
            'counts' => array_merge(array('total_open' => $total), $counts),
            'ignored' => $ignored,
            'findings' => $findings,
            'page' => $page,
            'per_page' => $per_page,
            'total_pages' => (int) max(1, ceil($total / $per_page)),
        );
    }

    private function finding($row)
    {
        $type = isset($row['type']) && is_string($row['type']) ? $row['type'] : '';
        $incomplete = false;

        $data = null;
        if (isset($row['data']) && is_string($row['data']) && $row['data'] !== '') {
            // Never instantiate objects from stored data.
            $data = @unserialize($row['data'], array('allowed_classes' => false));
            if (!is_array($data)) {
                $data = null;
                $incomplete = true;
            }
        }

        $title = self::clean_text(isset($row['shortMsg']) ? $row['shortMsg'] : '', 300);
        if ($title === '') {
            $title = 'Untitled finding';
            $incomplete = true;
        }
        if (!preg_match('/^[A-Za-z_]{1,20}$/', $type)) {
            $type = 'unknown';
            $incomplete = true;
        }

        $severity = isset($row['severity']) && is_numeric($row['severity']) ? (int) $row['severity'] : 0;

        return array(
            'id' => isset($row['id']) ? (int) $row['id'] : 0,
            'title' => $title,
            'severity' => $severity,
            'severity_label' => ucfirst(self::severity_key($severity)),
            'category' => isset(self::$categories[$type]) ? self::$categories[$type] : 'Other',
            'type' => $type,
            'component' => $data === null ? null : self::component($type, $data),
            'found_at' => self::iso(self::to_timestamp(isset($row['time']) ? $row['time'] : null)),
            'updated_at' => self::iso(self::to_timestamp(isset($row['lastUpdated']) ? $row['lastUpdated'] : null)),
            'incomplete' => $incomplete,
        );
    }

    /**
     * The plugin, theme or WordPress release a finding is about, using the
     * keys Wordfence stores for each finding type.
     */
    private static function component($type, $data)
    {
        $pick = function ($keys) use ($data) {
            foreach ($keys as $key) {
                if (isset($data[$key]) && is_scalar($data[$key]) && (string) $data[$key] !== '') {
                    return (string) $data[$key];
                }
            }
            return '';
        };

        $kind = '';
        $name = '';
        $version = '';
        $available = '';

        switch ($type) {
            case 'wfPluginUpgrade':
            case 'wfPluginVulnerable':
            case 'wfPluginRemoved':
                $kind = 'plugin';
                $name = $pick(array('Name', 'name', 'slug'));
                $version = $pick(array('Version', 'version'));
                $available = $type === 'wfPluginUpgrade' ? $pick(array('newVersion')) : '';
                break;
            case 'wfPluginAbandoned':
                $kind = 'plugin';
                $name = $pick(array('name', 'Name', 'slug'));
                $version = $pick(array('version', 'Version'));
                break;
            case 'wfThemeUpgrade':
                $kind = 'theme';
                $name = $pick(array('Name', 'name'));
                $version = $pick(array('version', 'Version'));
                $available = $pick(array('newVersion'));
                break;
            case 'wfUpgrade':
                $kind = 'core';
                $name = 'WordPress';
                $version = $pick(array('currentVersion'));
                $available = $pick(array('newVersion'));
                break;
            case 'file':
            case 'knownfile':
                $c_type = $pick(array('cType'));
                if (in_array($c_type, array('plugin', 'theme', 'core'), true)) {
                    $kind = $c_type;
                    $name = $c_type === 'core' ? 'WordPress' : $pick(array('cName'));
                    $version = $pick(array('cVersion'));
                }
                break;
        }

        if ($kind === '' || $name === '') {
            return null;
        }
        return array(
            'kind' => $kind,
            'name' => self::clean_text($name, 120),
            'version' => $version === '' ? null : self::clean_version($version),
            'available_version' => $available === '' ? null : self::clean_version($available),
        );
    }

    private function state_message($scan, $results)
    {
        $open = $results['counts']['total_open'];
        switch ($scan['state']) {
            case 'running':
                return 'A Wordfence scan is running now.';
            case 'never_scanned':
                return $open > 0
                    ? 'Wordfence has no record of a scan, but it holds open findings.'
                    : 'Wordfence has not scanned this site yet.';
            case 'failed':
                return $scan['failure']['label'];
            case 'completed':
                if ($open === 0 && $scan['full_scan_unfinished']) {
                    return 'The most recent scan completed with no open findings, but the last full scan did not finish.';
                }
                if ($open === 0) {
                    return 'The most recent scan completed with no open findings reported.';
                }
                return sprintf('The most recent scan completed with %d open finding%s.', $open, $open === 1 ? '' : 's');
        }
        return '';
    }

    // ===== HELPERS =====

    public static function severity_key($severity)
    {
        $severity = (int) $severity;
        if ($severity >= self::SEVERITY_CRITICAL) {
            return 'critical';
        }
        if ($severity >= self::SEVERITY_HIGH) {
            return 'high';
        }
        if ($severity >= self::SEVERITY_MEDIUM) {
            return 'medium';
        }
        if ($severity >= self::SEVERITY_LOW) {
            return 'low';
        }
        return 'info';
    }

    /**
     * Plain text: tags and entities removed, server paths replaced, length
     * bounded. The dashboard escapes it again before display.
     */
    public static function clean_text($value, $max)
    {
        if (!is_scalar($value)) {
            return '';
        }
        $text = wp_strip_all_tags(html_entity_decode((string) $value, ENT_QUOTES, 'UTF-8'));
        $text = self::redact_paths($text);
        $text = trim(preg_replace('/\s+/u', ' ', $text));
        if (function_exists('mb_substr')) {
            return mb_strlen($text) > $max ? mb_substr($text, 0, $max - 1) . '…' : $text;
        }
        return strlen($text) > $max ? substr($text, 0, $max - 1) . '…' : $text;
    }

    /**
     * Remove absolute server paths. Paths inside this WordPress install keep
     * their WordPress-relative part (as Wordfence shows them); any other
     * absolute path is replaced entirely.
     */
    public static function redact_paths($text)
    {
        $roots = array();
        $core = untrailingslashit(WPRC_Paths::core());
        foreach (array(WPRC_Paths::content(), $core) as $root) {
            $root = rtrim(str_replace('\\', '/', (string) $root), '/');
            if ($root !== '' && $root !== '.') {
                $roots[] = $root;
            }
        }
        $text = str_replace('\\', '/', $text);
        foreach ($roots as $root) {
            $replacement = $root === $core ? '' : 'wp-content';
            $text = preg_replace(
                '#' . preg_quote($root, '#') . '(?:/|(?=[\s"\'),;:]|$))#',
                $replacement === '' ? '' : $replacement . '/',
                $text
            );
        }
        // Unix-style absolute paths not preceded by a URL or word character.
        $text = preg_replace('#(?<![\w.:/~-])/(?:[\w.@+~-]+/)+[\w.@+~-]*#u', '[server path]', $text);
        // Windows drive paths.
        $text = preg_replace('#\b[A-Za-z]:/(?:[\w.@+~ -]+/)*[\w.@+~-]*#u', '[server path]', $text);
        return $text;
    }

    public static function clean_version($value)
    {
        $value = is_scalar($value) ? (string) $value : '';
        $value = preg_replace('/[^0-9A-Za-z.+_-]/', '', $value);
        return substr($value, 0, 40);
    }

    private static function to_timestamp($value)
    {
        if (!is_numeric($value)) {
            return null;
        }
        $timestamp = (int) floor((float) $value);
        return $timestamp > 0 ? $timestamp : null;
    }

    private static function iso($timestamp)
    {
        return $timestamp === null ? null : gmdate('c', $timestamp);
    }
}
