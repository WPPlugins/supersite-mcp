<?php
if (!defined('ABSPATH')) { exit; }

class WPRC_Module_Backups
{
    // Backups of each kind kept after a new one is made, unless the site
    // sets WPRC_BACKUP_KEEP (0 keeps everything).
    const DEFAULT_KEEP = 5;
    // Database rows read per query while writing the dump.
    const ROWS_PER_QUERY = 500;
    // Only files this module creates are listed, downloaded, restored or
    // deleted.
    const BACKUP_FILE_PATTERN = '/^(db|wp-content|uploads|themes|plugins)-backup-[0-9-]+\.(sql|sql\.gz|zip)(?:\.enc)?$/D';
    // Database dumps written from 2.6.0 say "-- Format: 2" in their header
    // and end with this line, so a cut-off file can be recognised.
    const DUMP_FORMAT = 2;
    const DUMP_END_MARKER = '-- End of backup';

    // Restore bookkeeping lives in the backup folder, not the database, so
    // it survives the database being replaced.
    const RESTORE_LOCK_FILE = 'restore.lock';
    const RESTORE_STATUS_FILE = 'restore-status.json';
    // A running restore whose status has not changed for this long is
    // treated as stopped (for example, the host ended the PHP process).
    const RESTORE_STALE_SECONDS = 600;
    // Rows go back in multi-row INSERTs of about this many bytes.
    const RESTORE_BATCH_BYTES = 524288;
    // Working tables: {prefix}wprctmpN while loading, {prefix}wprcoldN for
    // the replaced tables until they are dropped.
    const RESTORE_TMP_TAG = 'wprctmp';
    const RESTORE_OLD_TAG = 'wprcold';

    // The open backup file of a download in progress, sent after WordPress
    // has logged the request and added its no-cache headers.
    private $download = null;

    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/backups', array(
            'methods'  => 'GET,POST,DELETE',
            'callback' => array($this, 'handle'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
        add_filter('rest_pre_serve_request', array($this, 'serve_download'), 10, 4);
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/backup',
            'endpoint' => WPRC_Core_API::endpoint('backups'),
            'label' => 'Backup Operations',
            'description' => 'Create and download database and file backups, and restore database backups',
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
                $action = $request->get_param('action');
                if ($action === 'download') {
                    return $this->download_backup($request);
                }
                if ($action === 'restore_status') {
                    return $this->get_restore_status();
                }
                return $this->get_backups($request);
            case 'POST':
                if ($request->get_param('action') === 'restore') {
                    return $this->restore_database($request);
                }
                return $this->create_backup($request);
            case 'DELETE':
                return $this->delete_backup($request);
            default:
                return new WP_REST_Response(array('error' => 'Method not allowed'), 405);
        }
    }

    private function get_backups($request)
    {
        $backup_dir = $this->get_backup_dir();
        if (is_wp_error($backup_dir) && $backup_dir->get_error_code() === 'wprc_backup_dir_not_created') {
            // Configured correctly; the folder appears with the first backup.
            return new WP_REST_Response(array(
                'success' => true,
                'backups' => array(),
                'total' => 0,
                'keep_per_type' => $this->keep_count(),
                'message' => 'No backups found'
            ), 200);
        }
        if (is_wp_error($backup_dir)) {
            return new WP_REST_Response(array('error' => $backup_dir->get_error_message()), 503);
        }

        $backups = array();
        foreach ($this->backup_files($backup_dir) as $file) {
            $backups[] = array(
                'filename' => basename($file),
                'encrypted' => str_ends_with($file, '.enc'),
                'size' => filesize($file),
                'size_human' => size_format(filesize($file)),
                'type' => $this->backup_kind(basename($file)),
                'created' => gmdate('Y-m-d H:i:s', filemtime($file))
            );
        }

        return new WP_REST_Response(array(
            'success' => true,
            'backups' => $backups,
            'total' => count($backups),
            'keep_per_type' => $this->keep_count(),
            'message' => $backups ? '' : 'No backups found'
        ), 200);
    }

    private function create_backup($request)
    {
        $type = $request->get_param('type') ?? 'database';

        $backup_dir = $this->get_backup_dir(true);
        if (is_wp_error($backup_dir)) {
            return new WP_REST_Response(array('error' => $backup_dir->get_error_message()), 503);
        }

        // The folder is outside the web root (get_backup_dir() insists), so
        // it needs no .htaccess or index.php of its own.
        switch ($type) {
            case 'database':
                return $this->backup_database($backup_dir);
            case 'files':
                return $this->backup_files_zip($request, $backup_dir);
            case 'full':
                return $this->backup_full($request, $backup_dir);
            default:
                return new WP_REST_Response(array('error' => 'Invalid backup type. Use: database, files, or full'), 400);
        }
    }

    private function backup_database($backup_dir, $prune = true)
    {
        if (!WPRC_Backup_Crypto::ready()) {
            return new WP_REST_Response(['error'=>WPRC_Backup_Crypto::SETUP], 503);
        }
        global $wpdb;

        // Only this site's tables: other applications or WordPress installs
        // that share the database are not this site's to copy.
        $statuses = WPRC_Core_API::site_table_status();
        if (!$statuses) {
            return new WP_REST_Response(array('error' => 'Could not inspect the site tables.'), 500);
        }
        $estimated_bytes = 0;
        foreach ((array) $statuses as $status) {
            $estimated_bytes += (int) ($status['Data_length'] ?? 0);
            $estimated_bytes += (int) ($status['Index_length'] ?? 0);
        }
        if ($estimated_bytes > 52428800) {
            return new WP_REST_Response(array(
                'error' => 'The database is too large for the built-in backup method. Use a streaming host-level backup.'
            ), 413);
        }

        // Use the same inventory for the size check and the export.
        $tables = array_values(array_filter(
            array_column($statuses, 'Name'),
            function ($table) use ($wpdb) {
                return !$this->is_restore_work_table($table) && strcasecmp($table, $wpdb->prefix . 'wprc_ai') !== 0;
            }
        ));
        if ($wpdb->last_error || !in_array($wpdb->options, $tables, true)) {
            return new WP_REST_Response(array('error' => 'No tables found for this site'), 500);
        }

        // SET TRANSACTION applies only to the next transaction and fails if a caller
        // is already in one. Never use START alone, which would commit the caller's work.
        if (false === $wpdb->query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
            || false === $wpdb->query('START TRANSACTION WITH CONSISTENT SNAPSHOT')) {
            return new WP_REST_Response(['error'=>'Could not start a consistent database backup. Try a host snapshot.'], 500);
        }
        try {
            $result = $this->export_snapshot($backup_dir, $tables, $prune);
        } finally {
            $wpdb->query('ROLLBACK');
        }
        if ($result->get_status() === 200) {
            foreach ($statuses as $status) {
                if (in_array($status['Name'], $tables, true) && strcasecmp((string) $status['Engine'], 'InnoDB') !== 0) {
                    $data = $result->get_data();
                    $data['warning'] = 'Some tables do not support snapshots. Pause changes or take a host backup for a consistent copy.';
                    $result->set_data($data);
                    break;
                }
            }
        }
        return $result;
    }

    private function export_snapshot($backup_dir, $tables, $prune)
    {
        global $wpdb;
        $connection = $this->connection_id();
        if (!$connection) {
            return new WP_REST_Response(['error'=>'Could not verify the database connection.'], 500);
        }
        // Write as the dump is built instead of holding it all in memory.
        $use_gzip = function_exists('gzopen');
        $filename = $this->new_backup_filename($backup_dir, 'db', $use_gzip ? '.sql.gz.enc' : '.sql.enc');
        // A cancelled export must never appear in the recovery list or displace a completed copy.
        $final_path = $backup_dir . '/' . $filename;
        $filepath = $final_path . '.' . bin2hex(random_bytes(12)) . '.part';
        WPRC_Backup_Crypto::cleanup_on_exit($filepath);
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Stream large backups in bounded chunks without loading the whole file into memory.
        $handle = $use_gzip ? gzopen($filepath, 'wb6') : fopen($filepath, 'wb');
        if (!$handle) {
            return new WP_REST_Response(array('error' => 'Could not create the backup file'), 500);
        }
        $write = function ($text) use ($handle, $use_gzip) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Stream large backups in bounded chunks without loading the whole file into memory.
            $written = $use_gzip ? gzwrite($handle, $text) : fwrite($handle, $text);
            return $written !== false && $written === strlen($text);
        };
        $fail = function ($message) use ($handle, $use_gzip, $filepath) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Stream large backups in bounded chunks without loading the whole file into memory.
            $use_gzip ? gzclose($handle) : fclose($handle);
            wp_delete_file($filepath);
            return new WP_REST_Response(array('error' => $message), 500);
        };

        $ok = $write("-- WordPress Database Backup\n")
            && $write("-- Generated: " . current_time('mysql') . "\n")
            && $write("-- Site: " . get_bloginfo('url') . "\n")
            && $write("-- Tables: " . count($tables) . " with prefix " . $wpdb->prefix . "\n")
            && $write("-- Format: " . self::DUMP_FORMAT . "\n")
            && $write("-- ----------------------------------------\n\n");
        if (!$ok) {
            return $fail('Could not write the backup file');
        }

        $rows_written = 0;
        foreach ($tables as $table_name) {
            if (!preg_match('/^[A-Za-z0-9_$]+$/D', $table_name)) {
                return $fail('Unsupported table name.');
            }
            $create_table = $wpdb->get_row($wpdb->prepare('SHOW CREATE TABLE %i', $table_name), ARRAY_N);
            if ($wpdb->last_error || empty($create_table[1]) || !$this->valid_schema($create_table[1])) {
                return $fail('Could not read the structure of table ' . $table_name);
            }
            if (!$write("DROP TABLE IF EXISTS `{$table_name}`;\n" . $create_table[1] . ";\n\n")) {
                return $fail('Could not write the backup file');
            }

            for ($offset = 0; ; $offset += self::ROWS_PER_QUERY) {
                if ($table_name === $wpdb->options) {
                    $rows = $wpdb->get_results($wpdb->prepare(
                        'SELECT * FROM %i WHERE option_name NOT IN (%s,%s,%s,%s) AND option_name NOT LIKE %s LIMIT %d, %d',
                        $table_name, 'wprc_ai_owner', 'wp_remote_control_key_owner', 'wp_remote_control_key_binding', 'wp_remote_control_key_expires', $wpdb->esc_like('wp_remote_control_review_') . '%', $offset, self::ROWS_PER_QUERY
                    ), ARRAY_A);
                } else {
                    $rows = $wpdb->get_results($wpdb->prepare(
                        'SELECT * FROM %i LIMIT %d, %d', $table_name, $offset, self::ROWS_PER_QUERY
                    ), ARRAY_A);
                }
                if ($wpdb->last_error || !is_array($rows)) {
                    return $fail('Could not read rows from table ' . $table_name);
                }
                if (empty($rows)) {
                    break;
                }

                if (preg_grep('/^[A-Za-z0-9_$]+$/D', array_keys($rows[0]), PREG_GREP_INVERT)) {
                    return $fail('Unsupported column name.');
                }
                $columns = '`' . implode('`, `', array_keys($rows[0])) . '`';
                $chunk = '';
                foreach ($rows as $row) {
                    $values = array();
                    foreach ($row as $value) {
                        $values[] = $value === null ? 'NULL' : "'" . $wpdb->remove_placeholder_escape($wpdb->_real_escape($value)) . "'";
                    }
                    $chunk .= "INSERT INTO `{$table_name}` ({$columns}) VALUES (" . implode(', ', $values) . ");\n";
                }
                if (!$write($chunk)) {
                    return $fail('Could not write the backup file');
                }
                $rows_written += count($rows);

                if (count($rows) < self::ROWS_PER_QUERY) {
                    break;
                }
            }
            if (!$write("\n")) {
                return $fail('Could not write the backup file');
            }
        }
        if ($connection !== $this->connection_id()) {
            return $fail('Database connection changed during backup. Try again.');
        }
        if (!$write(self::DUMP_END_MARKER . "\n")) {
            return $fail('Could not write the backup file');
        }

        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Stream large backups in bounded chunks without loading the whole file into memory.
        $closed = $use_gzip ? gzclose($handle) : fclose($handle);
        clearstatcache(true, $filepath);
        if (!$closed || !filesize($filepath) || file_exists($final_path) || !WPRC_Backup_Crypto::seal($filepath, $final_path)) {
            wp_delete_file($filepath);
            return new WP_REST_Response(array('error' => 'Could not finalize database backup.'), 500);
        }

        $filepath = $final_path;
        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'Database backup created',
            'filename' => $filename,
            'size' => filesize($filepath),
            'size_human' => size_format(filesize($filepath)),
            'tables_count' => count($tables),
            'rows_count' => $rows_written,
            'removed_old_backups' => $prune ? $this->prune_old_backups($backup_dir, 'db') : array()
        ), 200);
    }

    private function backup_files_zip($request, $backup_dir)
    {
        if (!WPRC_Backup_Crypto::ready()) {
            return new WP_REST_Response(['error'=>WPRC_Backup_Crypto::SETUP], 503);
        }
        $target = $request->get_param('target') ?? 'wp-content';

        $allowed_targets = array(
            'wp-content' => WPRC_Paths::content(),
            'uploads' => wp_get_upload_dir()['basedir'],
            'themes' => get_theme_root(),
            'plugins' => WPRC_Paths::plugins()
        );

        if (!is_string($target) || !isset($allowed_targets[$target])) {
            return new WP_REST_Response(array('error' => 'Invalid target. Use: wp-content, uploads, themes, or plugins'), 400);
        }

        $source_dir = $allowed_targets[$target];
        if (!$source_dir || !is_dir($source_dir) || !is_readable($source_dir)) {
            return new WP_REST_Response(array('error' => 'Backup source directory unavailable'), 500);
        }
        $filename = $this->new_backup_filename($backup_dir, $target, '.zip.enc');
        $final_path = $backup_dir . '/' . $filename;
        $filepath = $final_path . '.' . bin2hex(random_bytes(12)) . '.part';
        WPRC_Backup_Crypto::cleanup_on_exit($filepath);

        if (!class_exists('ZipArchive')) {
            return new WP_REST_Response(array('error' => 'ZipArchive extension not available'), 500);
        }

        $zip = new ZipArchive();
        if ($zip->open($filepath, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
            return new WP_REST_Response(array('error' => 'Failed to create zip file'), 500);
        }

        $files_count = 0;
        $skipped = 0;
        $failed = 0;
        try {
            $this->add_directory_to_zip($zip, $source_dir, basename($source_dir), $files_count, $backup_dir, $skipped, $failed);
        } catch (RuntimeException $exception) {
            ++$failed;
        }
        if (!$zip->close() || !$files_count || !is_file($filepath) || !WPRC_Backup_Crypto::seal($filepath, $final_path)) {
            wp_delete_file($filepath);
            return new WP_REST_Response(array('error' => 'Failed to write zip file', 'skipped_count' => $skipped, 'failed_count' => $failed, 'success' => false), 500);
        }

        $filepath = $final_path;
        $complete = !$skipped && !$failed;
        $result = array(
            'success' => $complete,
            'partial' => !$complete,
            'skipped_count' => $skipped,
            'failed_count' => $failed,
            'message' => ucfirst($target) . ($complete ? ' backup created' : ' backup incomplete'),
            'filename' => $filename,
            'size' => filesize($filepath),
            'size_human' => size_format(filesize($filepath)),
            'files_count' => $files_count,
            'removed_old_backups' => $complete ? $this->prune_old_backups($backup_dir, $target) : array()
        );
        if (!$complete) {
            $result['error'] = 'Partial archive. Some files were skipped or could not be read.';
        }
        return new WP_REST_Response($result, $complete ? 200 : 500);
    }

    private function add_directory_to_zip($zip, $path, $relative_path, &$count, $backup_dir, &$skipped, &$failed)
    {
        $files = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($path, RecursiveDirectoryIterator::SKIP_DOTS),
            RecursiveIteratorIterator::LEAVES_ONLY
        );

        $max_file_size = 50 * 1024 * 1024; // 50MB limit per file
        $base = trailingslashit(wp_normalize_path($path));
        $backup_root = trailingslashit(wp_normalize_path($backup_dir));

        foreach ($files as $file) {
            if ($file->isLink()) {
                ++$skipped;
                continue;
            }
            if (!$file->isFile()) {
                continue;
            }
            $file_path = wp_normalize_path($file->getPathname());

            // Never put the backup folder inside a backup.
            if (strpos($file_path, $backup_root) === 0) {
                continue;
            }

            // Skip files larger than max size
            if ($file->getSize() > $max_file_size) {
                ++$skipped;
                continue;
            }

            if (!$file->isReadable() || !$zip->addFile($file->getPathname(), $relative_path . '/' . substr($file_path, strlen($base)))) {
                ++$failed;
                continue;
            }
            ++$count;
        }
    }

    private function backup_full($request, $backup_dir)
    {
        $db_result = $this->backup_database($backup_dir);

        $request->set_param('target', 'wp-content');
        $files_result = $this->backup_files_zip($request, $backup_dir);

        // Report a failure if either half failed, with both results.
        $ok = $db_result->get_status() === 200 && $files_result->get_status() === 200;
        $body = array(
            'success' => $ok,
            'message' => $ok ? 'Full backup created' : 'Full backup incomplete',
            'database' => $db_result->get_data(),
            'files' => $files_result->get_data()
        );
        if (!$ok) {
            $failed = $db_result->get_status() !== 200 ? $db_result : $files_result;
            $part = $failed === $db_result ? 'Database' : 'Files';
            $data = $failed->get_data();
            $body['error'] = $part . ' backup failed: ' . ($data['error'] ?? 'unknown error');
        }

        return new WP_REST_Response($body, $ok ? 200 : 500);
    }

    private function delete_backup($request)
    {
        $filename = basename((string) $request->get_param('filename')); // Prevent directory traversal

        if ($filename === '') {
            return new WP_REST_Response(array('error' => 'Filename is required'), 400);
        }
        if ($request->get_param('confirm') !== 'DELETE_BACKUP') {
            return new WP_REST_Response(array('error' => 'Backup deletion requires confirm=DELETE_BACKUP'), 400);
        }
        if (!preg_match(self::BACKUP_FILE_PATTERN, $filename)) {
            return new WP_REST_Response(array('error' => 'Only backup files made by this plugin can be deleted'), 400);
        }

        $backup_dir = $this->get_backup_dir();
        if (is_wp_error($backup_dir)) {
            return new WP_REST_Response(array('error' => $backup_dir->get_error_message()), 503);
        }
        $filepath = $backup_dir . '/' . $filename;

        if (!is_file($filepath)) {
            return new WP_REST_Response(array('error' => 'Backup file not found'), 404);
        }

        wp_delete_file($filepath);
        if (!file_exists($filepath)) {
            return new WP_REST_Response(array(
                'success' => true,
                'message' => 'Backup deleted successfully',
                'filename' => $filename
            ), 200);
        }

        return new WP_REST_Response(array('error' => 'Failed to delete backup'), 500);
    }

    /**
     * A file name no existing backup has. Two backups started in the same
     * second (a restore's safety copy right after a backup, for example)
     * would otherwise overwrite each other.
     */
    private function new_backup_filename($backup_dir, $kind, $extension)
    {
        $base = $kind . '-backup-' . gmdate('Y-m-d-His') . '-' . random_int(10000000, 99999999);
        $filename = $base . $extension;
        for ($n = 2; file_exists($backup_dir . '/' . $filename); $n++) {
            $filename = $base . '-' . $n . $extension;
        }
        return $filename;
    }

    /**
     * The path of a backup this module made, or an error response.
     */
    private function find_backup_file($filename)
    {
        $filename = basename((string) $filename);
        if ($filename === '') {
            return new WP_REST_Response(array('error' => 'Filename is required'), 400);
        }
        if (!preg_match(self::BACKUP_FILE_PATTERN, $filename)) {
            return new WP_REST_Response(array('error' => 'Only backup files made by this plugin are available'), 400);
        }
        $backup_dir = $this->get_backup_dir();
        if (is_wp_error($backup_dir)) {
            return new WP_REST_Response(array('error' => $backup_dir->get_error_message()), 503);
        }
        $path = $backup_dir . '/' . $filename;
        if (is_link($path) || !is_file($path)) {
            return new WP_REST_Response(array('error' => 'Backup file not found'), 404);
        }
        return $path;
    }

    /**
     * A backup holds the whole site, so reading one out needs the same
     * permission as making one: Remote changes on and Allow changes ticked
     * for this module.
     */
    private function download_backup($request)
    {
        if (!WPRC_Core_API::remote_writes_enabled() || !WPRC_Module_Loader::module_allows_writes('backups')) {
            return new WP_REST_Response(array(
                'error' => 'A backup holds the whole site, including password hashes and other plugins\' secrets, so downloading one needs Remote changes on and Allow changes ticked for Backup Operations.'
            ), 403);
        }

        $path = $this->find_backup_file($request->get_param('filename'));
        if ($path instanceof WP_REST_Response) {
            return $path;
        }
        // Reject unsafe streams before WordPress sends attachment headers.
        foreach (ob_get_status(true) as $buffer) {
            if (!($buffer['flags'] & PHP_OUTPUT_HANDLER_REMOVABLE)) {
                return new WP_REST_Response(['error' => 'The host prevents safe file streaming.'], 500);
            }
        }
        if (headers_sent()) {
            return new WP_REST_Response(['error' => 'The host prevents safe file streaming.'], 500);
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Stream large backups in bounded chunks without loading the whole file into memory.
        $handle = fopen($path, 'rb');
        if ($handle === false) {
            return new WP_REST_Response(array('error' => 'Could not read the backup file'), 500);
        }

        $filename = basename($path);
        $size = (int) filesize($path);
        $this->download = array('request' => $request, 'handle' => $handle);

        $types = array('gz' => 'application/gzip', 'zip' => 'application/zip', 'sql' => 'application/sql');
        $extension = strtolower(pathinfo($filename, PATHINFO_EXTENSION));

        // The JSON body is never sent: serve_download() sends the file. It
        // is what the API log records.
        $response = new WP_REST_Response(array(
            'success' => true,
            'message' => 'Backup download started',
            'filename' => $filename,
            'size' => $size,
        ), 200);
        $response->header('Content-Type', isset($types[$extension]) ? $types[$extension] : 'application/octet-stream');
        $response->header('Content-Disposition', 'attachment; filename="' . $filename . '"');
        // If the host applies compression it must determine the wire length.
        if (!ini_get('zlib.output_compression')) {
            $response->header('Content-Length', (string) $size);
        }
        $response->header('X-Content-Type-Options', 'nosniff');
        return $response;
    }

    /**
     * rest_pre_serve_request: send the file instead of the JSON body. This
     * runs after rest_post_dispatch, so the request is already logged and
     * the response carries the no-cache headers.
     */
    public function serve_download($served, $result, $request, $server)
    {
        if ($served || $this->download === null || $this->download['request'] !== $request) {
            return $served;
        }
        $handle = $this->download['handle'];
        $this->download = null;
        if (!($result instanceof WP_HTTP_Response) || $result->get_status() !== 200) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Stream large backups in bounded chunks without loading the whole file into memory.
            fclose($handle);
            return $served;
        }

        // A non-removable output buffer could loop forever or corrupt the archive.
        $ready = true;
        while (ob_get_level() > 0) {
            if (!(ob_get_status()['flags'] & PHP_OUTPUT_HANDLER_REMOVABLE) || !ob_end_clean()) {
                if (!headers_sent()) {
                    header_remove('Content-Length');
                    header_remove('Content-Disposition');
                    status_header(500);
                }
                $ready = false;
                break;
            }
        }
        while ($ready && !feof($handle)) {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Stream large backups in bounded chunks without loading the whole file into memory.
            $chunk = fread($handle, 1048576);
            if ($chunk === false || $chunk === '') {
                break;
            }
            // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Authorized binary attachment with nosniff. Escaping corrupts the archive.
            echo $chunk;
            flush();
            if (connection_aborted()) {
                break;
            }
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Stream large backups in bounded chunks without loading the whole file into memory.
        fclose($handle);
        return true;
    }

    private function read_restore_status($backup_dir)
    {
        $file = $backup_dir . '/' . self::RESTORE_STATUS_FILE;
        if (!is_file($file)) {
            return null;
        }
        $status = json_decode((string) file_get_contents($file), true);
        return is_array($status) ? $status : null;
    }

    private function write_restore_status($backup_dir, $status)
    {
        $status['updated_at'] = time();
        $status['updated'] = gmdate('Y-m-d H:i:s', $status['updated_at']);
        @file_put_contents($backup_dir . '/' . self::RESTORE_STATUS_FILE, wp_json_encode($status), LOCK_EX);
        return $status;
    }

    /**
     * The last restore: running, done, failed or interrupted.
     */
    private function get_restore_status()
    {
        $backup_dir = $this->get_backup_dir();
        $status = is_wp_error($backup_dir) ? null : $this->read_restore_status($backup_dir);
        if (is_wp_error($backup_dir) && $backup_dir->get_error_code() !== 'wprc_backup_dir_not_created') {
            return new WP_REST_Response(array('error' => $backup_dir->get_error_message()), 503);
        }
        if ($status === null) {
            return new WP_REST_Response(array('success' => true, 'restore' => array('state' => 'none')), 200);
        }

        if (($status['state'] ?? '') === 'running' && time() - (int) ($status['updated_at'] ?? 0) > self::RESTORE_STALE_SECONDS) {
            $status['state'] = 'interrupted';
            $status['message'] = ($status['step'] ?? '') === 'swapping'
                ? 'The restore stopped during the table swap. MySQL swaps all the tables at once or none, so the site has either its old database or the restored one. Check the site; the database from before the restore is in ' . ($status['safety_backup'] ?? 'the safety backup') . '.'
                : 'The restore stopped before it replaced anything, probably because the host ended the PHP process. The live database was not changed.';
        }
        return new WP_REST_Response(array('success' => true, 'restore' => $status), 200);
    }

    /**
     * Take the restore lock, clearing one left by a restore that stopped.
     */
    private function acquire_restore_lock($backup_dir)
    {
        $lock = $backup_dir . '/' . self::RESTORE_LOCK_FILE;
        if (is_file($lock)) {
            $status = $this->read_restore_status($backup_dir);
            $last = $status && isset($status['updated_at']) ? (int) $status['updated_at'] : (int) @filemtime($lock);
            if (time() - $last <= self::RESTORE_STALE_SECONDS) {
                return false;
            }
            wp_delete_file($lock);
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Atomic exclusive restore lock requires a local file handle.
        $handle = @fopen($lock, 'x');
        if ($handle === false) {
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Atomic exclusive restore lock requires a local file handle.
        fclose($handle);
        return $lock;
    }

    /**
     * Restore a database backup made by this module.
     *
     * The current database is saved first. The backup is then loaded into
     * new working tables, so a damaged file or a failed query leaves the
     * live site untouched, and all tables are swapped in with one RENAME
     * TABLE. SuperSite MCP's own settings and the API activity log are
     * kept as they are now, and the plugin stays active.
     */
    private function restore_database($request)
    {
        global $wpdb;

        if (is_multisite()) {
            return new WP_REST_Response(array('error' => 'Restoring is not available on multisite networks.'), 409);
        }
        if (defined('DB_ENGINE') && DB_ENGINE === 'sqlite') {
            return new WP_REST_Response(array('error' => 'Restoring needs a MySQL or MariaDB database.'), 409);
        }
        if ($request->get_param('confirm') !== 'RESTORE_DATABASE') {
            return new WP_REST_Response(array('error' => 'Restoring requires confirm=RESTORE_DATABASE'), 400);
        }

        $path = $this->find_backup_file($request->get_param('filename'));
        if ($path instanceof WP_REST_Response) {
            return $path;
        }
        $filename = basename($path);
        if ($this->backup_kind($filename) !== 'db') {
            return new WP_REST_Response(array('error' => 'Only database backups can be restored. Download file backups and restore them with your host\'s tools.'), 400);
        }

        if (!WPRC_Backup_Crypto::ready()) {
            return new WP_REST_Response(['error'=>WPRC_Backup_Crypto::SETUP], 503);
        }
        if (!str_ends_with($filename, '.enc')) {
            return $this->restore_checked($path, $filename);
        }
        $temp = dirname($path) . '/' . bin2hex(random_bytes(16)) . '.part' . (str_ends_with($filename, '.gz.enc') ? '.gz' : '.sql');
        WPRC_Backup_Crypto::cleanup_on_exit($temp);
        if (!WPRC_Backup_Crypto::transform($path, $temp, true)) {
            return new WP_REST_Response(['error'=>'Could not verify this backup. Check the key and the file.'], 400);
        }
        try {
            return $this->restore_checked($temp, $filename);
        } finally {
            wp_delete_file($temp);
        }
    }

    private function restore_checked($path, $filename)
    {
        global $wpdb;
        $header = $this->read_dump_header($path);
        if (is_wp_error($header)) {
            return new WP_REST_Response(array('error' => $header->get_error_message()), 400);
        }
        if ($header['prefix'] !== $wpdb->prefix) {
            return new WP_REST_Response(array(
                'error' => sprintf('This backup is for table prefix %s, but this site uses %s.', $header['prefix'], $wpdb->prefix)
            ), 409);
        }
        $site_url = untrailingslashit(get_bloginfo('url'));
        if (untrailingslashit($header['site']) !== $site_url) {
            return new WP_REST_Response(array(
                'error' => sprintf('This backup was made when the site address was %s, but it is now %s. Restoring it would change the address back; use a migration tool instead.', $header['site'], $site_url)
            ), 409);
        }

        $backup_dir = $this->get_backup_dir(true);
        if (is_wp_error($backup_dir)) {
            return new WP_REST_Response(array('error' => $backup_dir->get_error_message()), 503);
        }
        $lock = $this->acquire_restore_lock($backup_dir);
        if ($lock === false) {
            return new WP_REST_Response(array('error' => 'Another restore is already running on this site.'), 409);
        }

        // Keep going if the dashboard stops waiting; it can ask for the
        // status instead.
        ignore_user_abort(true);

        $status = $this->write_restore_status($backup_dir, array(
            'state' => 'running',
            'step' => 'safety_backup',
            'filename' => $filename,
            'started' => gmdate('Y-m-d H:i:s'),
            'rows' => 0,
        ));
        $map = array();

        try {
            // Working tables left by a restore that was stopped.
            $this->drop_restore_work_tables();

            // 1. Save the current database, without pruning, so the file
            // being restored is never removed to make room.
            $safety = $this->backup_database($backup_dir, false);
            $safety_data = $safety->get_data();
            if ($safety->get_status() !== 200) {
                return $this->fail_restore($backup_dir, $status, $map, 'The restore was cancelled because the current database could not be saved first: ' . ($safety_data['error'] ?? 'unknown error'));
            }
            $status['safety_backup'] = $safety_data['filename'];
            $status['step'] = 'loading';
            $status = $this->write_restore_status($backup_dir, $status);

            // 2. Load the backup into working tables.
            $loaded = $this->load_dump($path, $header, $backup_dir, $status, $map);
            if (is_wp_error($loaded)) {
                return $this->fail_restore($backup_dir, $status, $map, $loaded->get_error_message());
            }

            // 3. Keep this plugin's settings and keep it active.
            $status['step'] = 'keeping_settings';
            $status = $this->write_restore_status($backup_dir, $status);
            $kept = $this->carry_over_plugin_settings($map);
            if (is_wp_error($kept)) {
                return $this->fail_restore($backup_dir, $status, $map, $kept->get_error_message());
            }

            // 4. Swap the restored tables in.
            $status['step'] = 'swapping';
            $status = $this->write_restore_status($backup_dir, $status);
            $untouched = $this->swap_in_restored_tables($map);
            if (is_wp_error($untouched)) {
                return $this->fail_restore($backup_dir, $status, $map, $untouched->get_error_message());
            }
            wp_cache_flush();
            wp_clear_scheduled_hook('wprc_ai_cleanup');

            $message = sprintf('Database restored from %s. The database from before the restore was saved as %s. Reconnect apps and reassign the API key in WordPress after checking restored accounts.', $filename, $status['safety_backup']);
            $status['state'] = 'done';
            $status['step'] = 'done';
            $status['message'] = $message;
            $status['tables'] = count($map);
            $status['tables_not_in_backup'] = $untouched;
            $this->write_restore_status($backup_dir, $status);

            return new WP_REST_Response(array(
                'success' => true,
                'message' => $message,
                'filename' => $filename,
                'safety_backup' => $status['safety_backup'],
                'tables_restored' => count($map),
                'rows_restored' => $status['rows'],
                // Tables made since the backup are left as they are.
                'tables_not_in_backup' => $untouched,
                'kept' => array('SuperSite MCP settings', 'API activity log'),
            ), 200);
        } finally {
            wp_delete_file($lock);
        }
    }

    private function fail_restore($backup_dir, $status, $map, $message)
    {
        $this->drop_tables(array_values($map));
        $status['state'] = 'failed';
        $status['message'] = $message . ' The live database was not changed.';
        $this->write_restore_status($backup_dir, $status);
        return new WP_REST_Response(array('error' => $status['message'], 'safety_backup' => $status['safety_backup'] ?? null), 500);
    }

    /**
     * Site address, table prefix, table count and format from a dump's
     * header comments.
     */
    private function read_dump_header($path)
    {
        $gzip = substr($path, -3) === '.gz';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Stream large backups in bounded chunks without loading the whole file into memory.
        $handle = $gzip ? gzopen($path, 'rb') : fopen($path, 'rb');
        if (!$handle) {
            return new WP_Error('wprc_restore_read', 'Could not open the backup file.');
        }
        $header = array('format' => 1);
        for ($i = 0; $i < 12; $i++) {
            $line = $gzip ? gzgets($handle, 4096) : fgets($handle, 4096);
            if ($line === false || strncmp($line, '--', 2) !== 0) {
                break;
            }
            $line = trim($line);
            if ($i === 0 && $line !== '-- WordPress Database Backup') {
                break;
            }
            if (preg_match('/^-- Site: (\S+)$/', $line, $matches)) {
                $header['site'] = $matches[1];
            } elseif (preg_match('/^-- Tables: (\d+) with prefix (\S+)$/', $line, $matches)) {
                $header['tables'] = (int) $matches[1];
                $header['prefix'] = $matches[2];
            } elseif (preg_match('/^-- Format: (\d+)$/', $line, $matches)) {
                $header['format'] = (int) $matches[1];
            }
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Stream large backups in bounded chunks without loading the whole file into memory.
        $gzip ? gzclose($handle) : fclose($handle);

        if (!isset($header['site'], $header['tables'], $header['prefix']) || !in_array($header['format'], array(1, 2), true)) {
            return new WP_Error('wprc_restore_not_a_dump', 'This file is not a database backup made by SuperSite MCP.');
        }
        return $header;
    }

    private function is_restore_work_table($table)
    {
        global $wpdb;
        return (bool) preg_match(
            '/^' . preg_quote($wpdb->prefix, '/') . '(?:' . self::RESTORE_TMP_TAG . '|' . self::RESTORE_OLD_TAG . ')[0-9]+$/',
            $table
        );
    }

    private function drop_tables($tables)
    {
        global $wpdb;
        foreach ($tables as $table) {
            $wpdb->query($wpdb->prepare('DROP TABLE IF EXISTS %i', $table));
        }
    }

    private function connection_id()
    {
        global $wpdb;
        return $wpdb->get_var('SELECT CONNECTION_ID()');
    }

    private function site_tables()
    {
        global $wpdb;
        return (array) $wpdb->get_col($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($wpdb->prefix) . '%'));
    }

    private function drop_restore_work_tables()
    {
        $this->drop_tables(array_filter(
            $this->site_tables(),
            function ($table) {
                return $this->is_restore_work_table($table);
            }
        ));
    }

    // Only local SHOW CREATE TABLE output from trusted backups is supported.
    // Refuse external storage, executable comments and query-based definitions.
    private function valid_schema($sql)
    {
        return preg_match('/^CREATE TABLE \x60[A-Za-z0-9_$]+\x60 \(.+\) ENGINE=(?:InnoDB|MyISAM|Aria|MEMORY)\b/isD', $sql)
            && preg_match('~;|/\*|--|\#|\b(?:SELECT|DIRECTORY|CONNECTION|UNION|TABLESPACE|PARTITION|REFERENCES|OUTFILE|LOAD_FILE)\b~i', $sql) === 0
            && substr_count(strtoupper($sql), 'ENGINE=') === 1;
    }

    // Scan literals without recursive regular expressions or a row-size limit.
    private function valid_values($values, $columns)
    {
        $pos = 0;
        $length = strlen($values);
        for ($n = 0; $n < $columns; ++$n) {
            $separator = $n ? ', ' : '(';
            if (substr($values, $pos, strlen($separator)) !== $separator) {
                return false;
            }
            $pos += strlen($separator);
            if (substr($values, $pos, 4) === 'NULL') {
                $pos += 4;
                continue;
            }
            if (($values[$pos] ?? '') !== "'") {
                return false;
            }
            ++$pos;
            while ($pos < $length) {
                $pos += strcspn($values, "'\\", $pos);
                if ($pos >= $length || $values[$pos] === "'") {
                    break;
                }
                $pos += 2;
            }
            if ($pos >= $length) {
                return false;
            }
            ++$pos;
        }
        return substr($values, $pos) === ')';
    }

    private function db_error()
    {
        global $wpdb;
        $error = (string) $wpdb->last_error;
        return $error === '' ? 'unknown database error' : (strlen($error) > 300 ? substr($error, 0, 300) . '…' : $error);
    }

    /**
     * Load a dump into working tables. $map collects original table =>
     * working table.
     *
     * Only the statements this module writes are run: DROP TABLE IF EXISTS
     * (skipped), CREATE TABLE and INSERT INTO, for this site's prefix. The
     * API activity log is skipped so the current log is kept.
     */
    private function load_dump($path, $header, $backup_dir, &$status, &$map)
    {
        global $wpdb;

        $log_table = $wpdb->prefix . 'remote_control_logs';
        $ai_table = $wpdb->prefix . 'wprc_ai';
        $mode = $wpdb->get_var('SELECT @@SESSION.sql_mode');
        if ($mode === null || stripos($mode, 'NO_BACKSLASH_ESCAPES') !== false) {
            return new WP_Error('wprc_restore_sql_mode', 'This SQL mode cannot safely restore escaped literals.');
        }
        $tables_seen = 0;
        $batch = '';
        $batch_key = '';
        $last_beat = time();

        $run = function ($sql) use ($wpdb) {
            // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter -- Streamed SHOW CREATE and literal batches have no placeholder. Both are validated below before dispatch.
            return $wpdb->query($sql) !== false;
        };
        $flush = function () use (&$batch, &$batch_key, $run) {
            if ($batch === '') {
                return true;
            }
            $ok = $run($batch);
            $batch = '';
            $batch_key = '';
            return $ok ? true : new WP_Error('wprc_restore_query', 'Restoring rows failed: ' . $this->db_error());
        };
        $unexpected = function ($sql) {
            return new WP_Error(
                'wprc_restore_unexpected',
                'The backup contains an unsupported schema or statement. Restore only trusted backups made by this plugin.'
            );
        };
        $allowed = function ($table) use ($wpdb) {
            return strpos($table, $wpdb->prefix) === 0
                && preg_match('/^[A-Za-z0-9_$]+$/', $table)
                && !$this->is_restore_work_table($table);
        };

        $handler = function ($sql) use (&$map, &$tables_seen, &$batch, &$batch_key, &$last_beat, &$status, $log_table, $ai_table, $wpdb, $run, $flush, $unexpected, $allowed, $backup_dir) {
            if (preg_match('/^DROP TABLE IF EXISTS `([^`]+)`$/', $sql, $matches)) {
                return $allowed($matches[1]) ? true : $unexpected($sql);
            }

            if (preg_match('/^CREATE TABLE `([^`]+)`/', $sql, $matches)) {
                $table = $matches[1];
                if (!$allowed($table)) {
                    return $unexpected($sql);
                }
                $tables_seen++;
                if (strcasecmp($table, $log_table) === 0 || strcasecmp($table, $ai_table) === 0) {
                    return true;
                }
                if (!$this->valid_schema($sql)) {
                    return $unexpected($sql);
                }
                if (isset($map[$table])) {
                    return new WP_Error('wprc_restore_duplicate', 'The backup file creates table ' . $table . ' twice.');
                }
                $flushed = $flush();
                if ($flushed !== true) {
                    return $flushed;
                }
                $work_table = $wpdb->prefix . self::RESTORE_TMP_TAG . count($map);
                if (!$run('CREATE TABLE `' . $work_table . '`' . substr($sql, strlen($matches[0])))) {
                    return new WP_Error('wprc_restore_create', 'Could not create a copy of table ' . $table . ': ' . $this->db_error());
                }
                $map[$table] = $work_table;
                $status['table'] = $table;
                return true;
            }

            if (preg_match('/^INSERT INTO `([^`]+)` (\([^)]*\)) VALUES /', $sql, $matches)) {
                $table = $matches[1];
                if (strcasecmp($table, $log_table) === 0 || strcasecmp($table, $ai_table) === 0) {
                    return true;
                }
                if (!isset($map[$table])) {
                    return $unexpected($sql);
                }
                $values = substr($sql, strlen($matches[0]));
                if (!preg_match('/^\(\x60[A-Za-z0-9_$]+\x60(?:, \x60[A-Za-z0-9_$]+\x60)*\)$/D', $matches[2])
                    || !$this->valid_values($values, 1 + substr_count($matches[2], ','))) {
                    return $unexpected($sql);
                }
                $key = $table . $matches[2];
                if ($batch !== '' && ($key !== $batch_key || strlen($batch) + strlen($values) > self::RESTORE_BATCH_BYTES)) {
                    $flushed = $flush();
                    if ($flushed !== true) {
                        return $flushed;
                    }
                }
                if ($batch === '') {
                    $batch = 'INSERT INTO `' . $map[$table] . '` ' . $matches[2] . ' VALUES ' . $values;
                    $batch_key = $key;
                } else {
                    $batch .= ', ' . $values;
                }
                $status['rows']++;

                if (time() - $last_beat >= 2) {
                    $last_beat = time();
                    $status = $this->write_restore_status($backup_dir, $status);
                }
                return true;
            }

            return $unexpected($sql);
        };

        $saw_end = false;
        $result = $this->read_sql_statements($path, $handler, $saw_end);
        if ($result === true) {
            $result = $flush();
        }
        if ($result !== true) {
            return $result;
        }

        if ($tables_seen !== $header['tables'] || ($header['format'] >= 2 && !$saw_end)) {
            return new WP_Error('wprc_restore_incomplete', 'The backup file is incomplete (it ends early), so it was not restored.');
        }
        if (empty($map)) {
            return new WP_Error('wprc_restore_empty', 'The backup file contains no tables to restore.');
        }
        return true;
    }

    /**
     * Read SQL statements one at a time, without loading the file into
     * memory. Statements end at a semicolon outside quotes; comment lines
     * between statements are skipped. $saw_end is set when the dump's end
     * marker is found.
     */
    private function read_sql_statements($path, $callback, &$saw_end)
    {
        $gzip = substr($path, -3) === '.gz';
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Stream large backups in bounded chunks without loading the whole file into memory.
        $handle = $gzip ? gzopen($path, 'rb') : fopen($path, 'rb');
        if (!$handle) {
            return new WP_Error('wprc_restore_read', 'Could not open the backup file.');
        }

        $buffer = '';
        $quote = '';
        $escaped = false;
        $result = true;

        // Read in pieces of at most 1 MB; a long row simply spans pieces.
        while (($line = $gzip ? gzgets($handle, 1048576) : fgets($handle, 1048576)) !== false) {
            if ($quote === '' && !$escaped && trim($buffer) === '') {
                $trimmed = ltrim($line);
                if ($trimmed === '' || strncmp($trimmed, '--', 2) === 0) {
                    if (trim($trimmed) === self::DUMP_END_MARKER) {
                        $saw_end = true;
                    }
                    $buffer = '';
                    continue;
                }
            }

            if ($saw_end) {
                $result = new WP_Error('wprc_restore_trailing', 'Unexpected data after the backup end marker.');
                break;
            }
            $length = strlen($line);
            $start = 0;
            $pos = 0;
            if ($escaped) {
                // The character after a backslash that ended the last piece.
                $pos = 1;
                $escaped = false;
            }

            while ($pos < $length) {
                if ($quote === '') {
                    $pos += strcspn($line, "'\"`;", $pos);
                    if ($pos >= $length) {
                        break;
                    }
                    if ($line[$pos] === ';') {
                        $statement = trim($buffer . substr($line, $start, $pos - $start));
                        $buffer = '';
                        $pos++;
                        $start = $pos;
                        if ($statement !== '') {
                            $result = call_user_func($callback, $statement);
                            if ($result !== true) {
                                break 2;
                            }
                        }
                        continue;
                    }
                    $quote = $line[$pos];
                    $pos++;
                    continue;
                }

                $pos += strcspn($line, $quote === '`' ? '`' : $quote . '\\', $pos);
                if ($pos >= $length) {
                    break;
                }
                if ($line[$pos] === '\\') {
                    if ($pos + 1 >= $length) {
                        $escaped = true;
                        $pos = $length;
                        break;
                    }
                    $pos += 2;
                    continue;
                }
                $quote = '';
                $pos++;
            }
            $buffer .= substr($line, $start);
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Stream large backups in bounded chunks without loading the whole file into memory.
        $gzip ? gzclose($handle) : fclose($handle);

        if ($result !== true) {
            return $result;
        }
        if ($quote !== '' || trim($buffer) !== '') {
            return new WP_Error('wprc_restore_incomplete', 'The backup file ends in the middle of a statement, so it is incomplete.');
        }
        return true;
    }

    /**
     * In the restored options table, put back this plugin's current
     * settings (so the API key and modules stay as they are) and keep the
     * plugin active.
     */
    private function carry_over_plugin_settings($map)
    {
        global $wpdb;

        if (!isset($map[$wpdb->options])) {
            return new WP_Error('wprc_restore_options', 'The backup has no site options table.');
        }
        $restored_options = $map[$wpdb->options];
        $like = $wpdb->esc_like('wp_remote_control_') . '%';

        // Copy only the current site's settings to the shadow table. Never carry
        // an approval or an assignment into a potentially different set of users.
        if ($wpdb->query($wpdb->prepare(
            'DELETE FROM %i WHERE option_name LIKE %s OR option_name = %s', $restored_options, $like, 'wprc_ai_owner'
        )) === false || $wpdb->query($wpdb->prepare(
            'INSERT INTO %i (option_name, option_value, autoload)
             SELECT option_name, option_value, autoload FROM %i
             WHERE option_name LIKE %s AND option_name NOT IN (%s,%s,%s) AND option_name NOT LIKE %s',
            $restored_options, $wpdb->options, $like, 'wp_remote_control_key_owner', 'wp_remote_control_key_binding', 'wp_remote_control_key_expires',
            $wpdb->esc_like('wp_remote_control_review_') . '%'
        )) === false) {
            return new WP_Error('wprc_restore_settings', 'Could not preserve plugin settings: ' . $this->db_error());
        }

        $self = plugin_basename(dirname(__DIR__, 2) . '/supersite-mcp.php');
        $raw = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM %i WHERE option_name = %s", $restored_options, 'active_plugins'));
        if ($wpdb->last_error) {
            return new WP_Error('wprc_restore_settings', 'Could not read the restored plugin list.');
        }
        $active = $raw === null ? array() : unserialize($raw, array('allowed_classes' => false));
        if (!is_array($active) || array_filter($active, 'is_string') !== $active) {
            return new WP_Error('wprc_restore_settings', 'Invalid active plugin list.');
        }
        $legacy = 'wp-remote-control-admin-plugin/wp-remote-control-admin-plugin.php';
        $previous = 'super-site-control/super-site-control.php';
        if (!in_array($self, $active, true) || in_array($legacy, $active, true) || in_array($previous, $active, true)) {
            $active = array_values(array_diff($active, [$legacy, $previous, $self]));
            $active[] = $self;
            sort($active);
            $ok = $raw === null
                ? $wpdb->insert($restored_options, array('option_name' => 'active_plugins', 'option_value' => serialize($active), 'autoload' => 'yes'))
                : $wpdb->update($restored_options, array('option_value' => serialize($active)), array('option_name' => 'active_plugins'));
            if ($ok === false) {
                return new WP_Error('wprc_restore_settings', 'Could not keep SuperSite MCP active: ' . $this->db_error());
            }
        }
        return true;
    }

    /**
     * Swap the working tables in with one RENAME TABLE, which MySQL and
     * MariaDB carry out for every table or none. Returns this site's tables
     * that were not in the backup (left as they are).
     */
    private function swap_in_restored_tables($map)
    {
        global $wpdb;

        $live = $this->site_tables();
        if ($wpdb->last_error || !$live) {
            return new WP_Error('wprc_restore_tables', 'Could not list current tables.');
        }
        $renames = array();
        $replaced = array();
        foreach ($map as $table => $work_table) {
            if (in_array($table, $live, true)) {
                $old_table = $wpdb->prefix . self::RESTORE_OLD_TAG . count($replaced);
                array_push($renames, $table, $old_table);
                $replaced[] = $old_table;
            }
            array_push($renames, $work_table, $table);
        }

        // Move current grants out of service atomically with the options swap.
        // A failed swap leaves ownership, grants and pending reviews intact.
        $ai_table = $wpdb->prefix . 'wprc_ai';
        if (in_array($ai_table, $live, true)) {
            $old_table = $wpdb->prefix . self::RESTORE_OLD_TAG . count($replaced);
            array_push($renames, $ai_table, $old_table);
            $replaced[] = $old_table;
        }
        $pair_count = intdiv(count($renames), 2);
        if (!$pair_count || count($renames) !== 2 * $pair_count) {
            return new WP_Error('wprc_restore_swap', 'Invalid restore table pairs.');
        }
        // One atomic operation. Each source and destination is a bound identifier.
        // The scanner cannot count repeated pairs of placeholders outside IN clauses.
        $additional_pairs = str_repeat(', %i TO %i', $pair_count - 1);
        // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber,PluginCheck.Security.DirectDB.UnescapedDBParameter -- All extra rename pairs are repeats of the same literal identifier placeholders.
        if ($wpdb->query($wpdb->prepare('RENAME TABLE %i TO %i' . $additional_pairs, $renames)) === false) {
            return new WP_Error('wprc_restore_swap', 'Could not swap the restored tables in: ' . $this->db_error());
        }
        $this->drop_tables($replaced);

        $log_table = $wpdb->prefix . 'remote_control_logs';
        return array_values(array_filter($live, function ($table) use ($map, $log_table, $ai_table) {
            return !isset($map[$table]) && $table !== $log_table && $table !== $ai_table && !$this->is_restore_work_table($table);
        }));
    }

    /**
     * Backup files in the folder, newest first.
     */
    private function backup_files($backup_dir)
    {
        $files = array();
        foreach ((array) glob($backup_dir . '/*') as $file) {
            if (!is_link($file) && is_file($file) && preg_match(self::BACKUP_FILE_PATTERN, basename($file))) {
                $files[] = $file;
            }
        }
        usort($files, function ($a, $b) {
            return filemtime($b) - filemtime($a) ?: strcmp(basename($b), basename($a));
        });
        return $files;
    }

    /**
     * "db", "wp-content", "uploads", "themes" or "plugins".
     */
    private function backup_kind($filename)
    {
        return preg_match(self::BACKUP_FILE_PATTERN, $filename, $matches) ? $matches[1] : '';
    }

    private function keep_count()
    {
        return defined('WPRC_BACKUP_KEEP') ? max(0, (int) WPRC_BACKUP_KEEP) : self::DEFAULT_KEEP;
    }

    /**
     * Delete the oldest backups of one kind beyond the number to keep.
     */
    private function prune_old_backups($backup_dir, $kind)
    {
        $keep = $this->keep_count();
        if ($keep === 0) {
            return array();
        }

        $removed = array();
        $same_kind = array_values(array_filter($this->backup_files($backup_dir), function ($file) use ($kind) {
            return $this->backup_kind(basename($file)) === $kind;
        }));
        foreach (array_slice($same_kind, $keep) as $old) {
            wp_delete_file($old);
            if (!file_exists($old)) {
                $removed[] = basename($old);
            }
        }
        return $removed;
    }

    private function get_backup_dir($create = false)
    {
        if (!defined('WPRC_BACKUP_DIR') || trim((string) WPRC_BACKUP_DIR) === '') {
            return new WP_Error(
                'wprc_backup_dir_required',
                'Backups are disabled until WPRC_BACKUP_DIR is configured outside the WordPress web root.'
            );
        }

        $directory = untrailingslashit(wp_normalize_path((string) WPRC_BACKUP_DIR));
        if ($directory === '' || (!preg_match('#^([A-Za-z]:)?/#', $directory))) {
            return new WP_Error('wprc_backup_dir_invalid', 'WPRC_BACKUP_DIR must be an absolute path.');
        }

        // The public directories can be mapped independently of the core root.
        $roots = array(
            WPRC_Paths::core(), WPRC_Paths::content(), WPRC_Paths::plugins(),
            WPRC_Paths::mu_plugins(), get_theme_root(), wp_get_upload_dir()['basedir'],
        );
        if (!empty($_SERVER['DOCUMENT_ROOT'])) {
            $docroot = realpath(sanitize_text_field(wp_unslash($_SERVER['DOCUMENT_ROOT'])));
            if ($docroot) {
                $roots[] = $docroot;
            }
        }
        // Resolve aliases such as /tmp and symlinked parents before creating any folder.
        $ancestor = $directory;
        while (!file_exists($ancestor) && dirname($ancestor) !== $ancestor) {
            $ancestor = dirname($ancestor);
        }
        $resolved = realpath($ancestor);
        if (!$resolved || !$this->outside_site($resolved, $roots) || !$this->outside_site($directory, $roots)) {
            return new WP_Error('wprc_backup_dir_unsafe', 'WPRC_BACKUP_DIR must be outside WordPress and its public directories.');
        }

        $new_directory = $create && !is_dir($directory);
        if ($new_directory && !wp_mkdir_p($directory)) {
            return new WP_Error('wprc_backup_dir_create_failed', 'Unable to create the configured backup directory.');
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Only a newly created private local backup directory, before any plaintext is staged.
        if ($new_directory && !chmod($directory, 0700)) {
            return new WP_Error('wprc_backup_dir_permissions', 'Unable to restrict the private backup directory.');
        }
        if (!$create && !file_exists($directory)) {
            return new WP_Error('wprc_backup_dir_not_created', 'The backup directory has not been created yet.');
        }

        if (!is_dir($directory) || !is_readable($directory) || ($create && !wp_is_writable($directory))) {
            return new WP_Error('wprc_backup_dir_unavailable', 'The configured backup directory is unavailable.');
        }

        $real_directory = realpath($directory);
        if (!$real_directory || !$this->outside_site($real_directory, $roots)) {
            return new WP_Error('wprc_backup_dir_unsafe', 'The backup directory resolves inside a WordPress directory.');
        }

        if ($create && DIRECTORY_SEPARATOR === '/' && (fileperms($real_directory) & 0077)) {
            return new WP_Error('wprc_backup_dir_permissions', 'Set the private backup folder permissions to 0700.');
        }
        return untrailingslashit(wp_normalize_path($real_directory));
    }

    private function outside_site($directory, $roots)
    {
        $path = trailingslashit(wp_normalize_path($directory));
        foreach ($roots as $root) {
            if (!$root) {
                continue;
            }
            foreach (array_unique(array($root, realpath($root) ?: $root)) as $base) {
                $prefix = trailingslashit(wp_normalize_path($base));
                if (strncasecmp($path, $prefix, strlen($prefix)) === 0) {
                    return false;
                }
            }
        }
        return true;
    }
}
