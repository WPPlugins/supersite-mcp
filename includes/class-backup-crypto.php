<?php
/** Authenticated, bounded-memory file encryption for private local backups. */
defined('ABSPATH') || exit;

final class WPRC_Backup_Crypto
{
    private const MAGIC = "SSC1";
    private const CHUNK = 65536;
    public const SETUP = 'Backups require PHP Sodium and a unique 64-hex WPRC_BACKUP_KEY in wp-config.php. Store its recovery copy separately.';

    public static function ready()
    {
        return defined('WPRC_BACKUP_KEY') && is_string(WPRC_BACKUP_KEY)
            && preg_match('/^[a-fA-F0-9]{64}$/D', WPRC_BACKUP_KEY)
            && function_exists('sodium_crypto_secretstream_xchacha20poly1305_init_push')
            && function_exists('sodium_crypto_secretstream_xchacha20poly1305_init_pull')
            && function_exists('sodium_crypto_secretstream_xchacha20poly1305_push')
            && function_exists('sodium_crypto_secretstream_xchacha20poly1305_pull');
    }

    // The files live in a private local directory. Stream directly to avoid
    // buffering an entire archive in memory or transferring secrets over FTP.
    public static function transform($source, $dest, $decrypt)
    {
        if (!self::ready() || !is_file($source) || is_link($source) || file_exists($dest)) {
            return false;
        }
        // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Local streaming with bounded memory and exclusive output requires native file handles.
        $in = fopen($source, 'rb');
        if (!$in) {
            return false;
        }
        $out = null;
        $ok = false;
        try {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Local streaming with bounded memory and exclusive output requires native file handles.
            $out = fopen($dest, 'xb');
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Restrict the exclusive private output before writing any data.
            if (!$out || !chmod($dest, 0600)) {
                return false;
            }
            $key = hex2bin(WPRC_BACKUP_KEY);
            if ($decrypt) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Local streaming with bounded memory and exclusive output requires native file handles.
                if (fread($in, 4) !== self::MAGIC) {
                    return false;
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Local streaming with bounded memory and exclusive output requires native file handles.
                $header = fread($in, SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_HEADERBYTES);
                $state = sodium_crypto_secretstream_xchacha20poly1305_init_pull($header, $key);
            } else {
                [$state, $header] = sodium_crypto_secretstream_xchacha20poly1305_init_push($key);
                $prefix = self::MAGIC . $header;
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Local streaming with bounded memory and exclusive output requires native file handles.
                if (fwrite($out, $prefix) !== strlen($prefix)) {
                    return false;
                }
            }
            $size = self::CHUNK + ($decrypt ? SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES : 0);
            // All full frames are MESSAGE. The last, always shorter frame
            // must be FINAL, including an empty FINAL for exact multiples.
            do {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Local streaming with bounded memory and exclusive output requires native file handles.
                $chunk = fread($in, $size);
                if ($chunk === false || (strlen($chunk) < $size && !feof($in))) {
                    return false;
                }
                $last = strlen($chunk) < $size;
                $tag = $last ? SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL
                    : SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE;
                if ($decrypt) {
                    $frame = sodium_crypto_secretstream_xchacha20poly1305_pull($state, $chunk, self::MAGIC);
                    if ($frame === false || $frame[1] !== $tag) {
                        return false;
                    }
                    $bytes = $frame[0];
                } else {
                    $bytes = sodium_crypto_secretstream_xchacha20poly1305_push($state, $chunk, self::MAGIC, $tag);
                }
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- Local streaming with bounded memory and exclusive output requires native file handles.
                if (fwrite($out, $bytes) !== strlen($bytes)) {
                    return false;
                }
            } while (!$last);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Local streaming with bounded memory and exclusive output requires native file handles.
            $ok = fflush($out) && fclose($out);
            return $ok;
        } catch (Throwable $error) {
            return false;
        } finally {
            // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Local streaming with bounded memory and exclusive output requires native file handles.
            fclose($in);
            if (is_resource($out)) {
                // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Local streaming with bounded memory and exclusive output requires native file handles.
                fclose($out);
            }
            if (!$ok && $out) {
                wp_delete_file($dest);
            }
        }
    }

    public static function cleanup_on_exit($path)
    {
        register_shutdown_function(static function () use ($path) {
            if (is_file($path)) {
                wp_delete_file($path);
            }
        });
    }

    public static function seal($plain, $final)
    {
        $part = $plain . '.sealed';
        self::cleanup_on_exit($part);
        try {
            if (!self::transform($plain, $part, false)) {
                return false;
            }
            wp_delete_file($plain);
            // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename -- Same-directory atomic publication. A copy fallback could expose an incomplete archive.
            if (file_exists($plain) || file_exists($final) || !rename($part, $final)) {
                wp_delete_file($part);
                return false;
            }
            return true;
        } finally {
            if (is_file($plain)) {
                wp_delete_file($plain);
            }
        }
    }
}
