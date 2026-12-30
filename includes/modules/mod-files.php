<?php
if (!defined('ABSPATH')) { exit; }

class WPRC_Module_Files
{
    private $readable_extensions = array('txt', 'log', 'json', 'css', 'md');
    private $max_read_bytes = 209715;

    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/files', array(
            'methods'  => 'GET',
            'callback' => array($this, 'read_path'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/read-safe-files',
            'endpoint' => WPRC_Core_API::endpoint('files'),
            'label' => 'File Viewer',
            'description' => 'Read bounded non-executable files under the content directory',
            'methods' => array('GET'),
            'auth_required' => true,
            'auth_type' => 'bearer'
        ));
    }

    public function read_path($request)
    {
        $path = $request->get_param('path');
        if (!is_string($path) || trim($path) === '' || preg_match('/[\x00-\x1F:]/', $path)) {
            return new WP_REST_Response(array('error' => 'Path parameter required'), 400);
        }

        // Paths are relative to the configured content directory. Keep the old
        // wp-content prefix as a logical alias, even on relocated installations.
        $content_dir = WPRC_Paths::content();
        $parts = explode('/', trim(wp_normalize_path(trim($path)), '/'));
        if (in_array($parts[0], array('wp-content', wp_basename($content_dir)), true)) {
            array_shift($parts);
        }
        $content_root = realpath($content_dir);
        if ($content_root === false) {
            return new WP_REST_Response(array('error' => 'Content directory unavailable'), 403);
        }
        $candidate = $content_root;
        foreach ($parts as $part) {
            if ($part === '' || $part[0] === '.' || is_link($candidate . DIRECTORY_SEPARATOR . $part)) {
                return new WP_REST_Response(array('error' => 'Invalid path or symbolic link'), 403);
            }
            $candidate .= DIRECTORY_SEPARATOR . $part;
        }
        $full_path = realpath($candidate);
        if ($full_path === false || !$this->is_within($full_path, $content_root)) {
            return new WP_REST_Response(array('error' => 'Only existing paths under the content directory are available'), 403);
        }

        if (is_dir($full_path)) {
            return $this->list_directory($full_path);
        }

        if (!is_file($full_path) || !$this->is_readable_file($full_path)) {
            return new WP_REST_Response(array('error' => 'This file type is not available'), 403);
        }

        $size = filesize($full_path);
        if ($size === false) {
            return new WP_REST_Response(array('error' => 'Unable to inspect file'), 500);
        }

        $handle = fopen($full_path, 'rb'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- WP_Filesystem lacks bounded offset reads.
        if ($handle === false) {
            return new WP_REST_Response(array('error' => 'Unable to read file'), 500);
        }

        // Logs grow at the end, so a large log returns its newest part.
        // Other files return their beginning. from=start or from=end
        // overrides this.
        $from = $request->get_param('from');
        if ($from !== 'start' && $from !== 'end') {
            $from = strtolower(pathinfo($full_path, PATHINFO_EXTENSION)) === 'log' ? 'end' : 'start';
        }

        $offset = $from === 'end' ? max(0, $size - $this->max_read_bytes) : 0;
        if ($offset > 0) {
            fseek($handle, $offset);
        }
        $content = (string) stream_get_contents($handle, $this->max_read_bytes);
        fclose($handle); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- WP_Filesystem lacks bounded offset reads.

        return new WP_REST_Response(array(
            'success' => true,
            'content' => $this->redact_secrets($content),
            'size' => $size,
            'from' => $from,
            'truncated' => $size > strlen($content),
            'bytes_returned' => strlen($content),
        ), 200);
    }

    /** For MCP counts only. The REST file viewer remains confined to content. */
    public function list_application_directory($request)
    {
        $root = match ($request->get_param('folder')) {
            'plugins' => WPRC_Paths::plugins(),
            'themes' => get_theme_root(),
            default => '',
        };
        if (!$root || !is_dir($root) || !is_readable($root)) {
            return new WP_REST_Response(array('error' => 'Directory unavailable'), 403);
        }
        return $this->list_directory($root);
    }

    private function list_directory($path)
    {
        $entries = array();
        foreach ((array) scandir($path) as $name) {
            if ($name === '.' || $name === '..' || strpos($name, '.') === 0) {
                continue;
            }

            $entry_path = $path . DIRECTORY_SEPARATOR . $name;
            if (is_link($entry_path)) {
                continue;
            }

            $entries[] = array(
                'name' => $name,
                'type' => is_dir($entry_path) ? 'directory' : 'file',
                'size' => is_file($entry_path) ? (int) filesize($entry_path) : null,
                'readable' => is_dir($entry_path) || $this->is_readable_file($entry_path),
            );

            if (count($entries) >= 500) {
                break;
            }
        }

        return new WP_REST_Response(array(
            'success' => true,
            'files' => $entries,
            'truncated' => count($entries) >= 500,
        ), 200);
    }

    private function is_within($path, $root)
    {
        return $path === $root || strpos($path, rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR) === 0;
    }

    private function is_readable_file($path)
    {
        $extension = strtolower(pathinfo($path, PATHINFO_EXTENSION));
        if (!defined('WP_REMOTE_CONTROL_ALLOW_LOG_READS') || WP_REMOTE_CONTROL_ALLOW_LOG_READS !== true) {
            if ($extension === 'log' || (defined('WP_DEBUG_LOG') && is_string(WP_DEBUG_LOG) && realpath(WP_DEBUG_LOG) === $path)) {
                return false;
            }
        }
        return in_array($extension, $this->readable_extensions, true);
    }

    private function redact_secrets($content)
    {
        $patterns = array(
            '/(authorization\\s*[:=]\\s*bearer\\s+)[^\\s]+/i',
            '/((?:api[_-]?key|password|secret|token)\\s*[:=]\\s*)[^\\s,;]+/i',
        );

        return preg_replace($patterns, '$1[REDACTED]', $content);
    }
}
