<?php
defined('ABSPATH') || exit;

trait WPRC_AI_Store
{
    // A missing record and a storage outage have different OAuth semantics.
    // A failed read stays failed for the remainder of this request.
    private $read_failed = false;

    public function storage_read_failed()
    {
        return $this->read_failed;
    }

    private static function install()
    {
        global $wpdb;
        $table = $wpdb->prefix . 'wprc_ai';
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        dbDelta("CREATE TABLE $table (
            kind varchar(16) NOT NULL,
            ref char(64) NOT NULL,
            payload longtext NOT NULL,
            expires bigint unsigned NOT NULL,
            PRIMARY KEY  (kind,ref),
            KEY expires (expires)
        ) " . $wpdb->get_charset_collate() . ";");
        if ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($table))) !== $table) {
            return false;
        }
        // A previous site owner may have been disabled without DROP permission.
        // Never reuse their grants, tokens or pending actions on fresh enable.
        if (!get_option('wprc_ai_owner')) {
            return $wpdb->query($wpdb->prepare('DELETE FROM %i', $table)) !== false;
        }
        return true;
    }

    public static function deactivate()
    {
        global $wpdb;
        delete_option('wprc_ai_owner');
        wp_clear_scheduled_hook('wprc_ai_cleanup');
        $cleared = $wpdb->query($wpdb->prepare('DROP TABLE IF EXISTS %i', $wpdb->prefix . 'wprc_ai'));
        return $cleared !== false && !get_option('wprc_ai_owner');
    }

    public function cleanup()
    {
        global $wpdb;
        if (get_option('wprc_ai_owner')) {
            $wpdb->query($wpdb->prepare("DELETE FROM %i WHERE expires <= %d", $wpdb->prefix . 'wprc_ai', time()));
        }
    }

    // Only hashes of bearer credentials and single-use tickets are indexed.
    private function ref($id)
    {
        return hash('sha256', (string) $id);
    }

    public function put($type, $id, $value, $ttl)
    {
        global $wpdb;
        $json = wp_json_encode($value);
        if (!$json || !$this->owner()) {
            return false;
        }
        return 1 === $wpdb->query($wpdb->prepare(
            "INSERT IGNORE INTO %i (kind,ref,payload,expires) VALUES (%s,%s,%s,%d)",
            $wpdb->prefix . 'wprc_ai', $type, $this->ref($id), $json, time() + $ttl
        ));
    }

    private function read_record($type, $id, $consume)
    {
        global $wpdb;
        if (!$this->owner()) {
            return false;
        }
        $ref = $this->ref($id);
        $table = $wpdb->prefix . 'wprc_ai';
        $data = $wpdb->get_var($wpdb->prepare(
            "SELECT payload FROM %i WHERE kind=%s AND ref=%s AND expires>%d", $table, $type, $ref, time()
        ));
        if ($wpdb->last_error) {
            $this->read_failed = true;
            return false;
        }
        $decoded = $data ? json_decode($data, true) : null;
        if (!is_array($decoded) || !$consume) {
            return is_array($decoded) ? $decoded : false;
        }
        if ($type === 'pending') {
            // Claim once, leaving a short-lived status without the proposal content.
            $progress = wp_json_encode([
                'grant'=>$decoded['grant'], 'name'=>$decoded['name'], 'report'=>['status'=>'processing']
            ]);
            $changed = $wpdb->query($wpdb->prepare(
                "UPDATE %i SET kind='processing', payload=%s, expires=%d
                 WHERE kind='pending' AND ref=%s AND expires>%d AND BINARY payload=%s",
                $table, $progress, time() + 600, $ref, time(), $data
            ));
        } else {
            $changed = $wpdb->query($wpdb->prepare(
                "DELETE FROM %i WHERE kind=%s AND ref=%s AND expires>%d AND BINARY payload=%s",
                $table, $type, $ref, time(), $data
            ));
        }
        return $changed === 1 ? $decoded : false;
    }

    public function get($type, $id)
    {
        return $this->read_record($type, $id, false);
    }

    public function take($type, $id)
    {
        return $this->read_record($type, $id, true);
    }

    public function forget($type, $id)
    {
        global $wpdb;
        return $wpdb->delete($wpdb->prefix . 'wprc_ai', ['kind'=>$type, 'ref'=>$this->ref($id)]);
    }

    private function records($type, $count = 100)
    {
        global $wpdb;
        $rows = $wpdb->get_col($wpdb->prepare(
            "SELECT payload FROM %i WHERE kind=%s AND expires>%d ORDER BY expires DESC LIMIT %d",
            $wpdb->prefix . 'wprc_ai', $type, time(), $count
        ));
        return array_filter(array_map(static function ($json) { return json_decode($json, true); }, $rows));
    }

    public function limit($bucket, $maximum, $seconds)
    {
        global $wpdb;
        $ip = sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'] ?? ''));
        $ref = $this->ref($bucket . '|' . $ip . '|' . intdiv(time(), $seconds));
        $table = $wpdb->prefix . 'wprc_ai';
        if (false === $wpdb->query($wpdb->prepare(
            "INSERT INTO %i (kind,ref,payload,expires) VALUES ('limit',%s,'1',%d)
             ON DUPLICATE KEY UPDATE payload=CAST(payload AS UNSIGNED)+1", $table, $ref, time()+$seconds
        ))) {
            return false;
        }
        $hits = $wpdb->get_var($wpdb->prepare("SELECT payload FROM %i WHERE kind='limit' AND ref=%s", $table, $ref));
        return $hits && (int) $hits <= $maximum;
    }
}
