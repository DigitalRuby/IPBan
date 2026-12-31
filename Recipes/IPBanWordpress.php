<?php
/*
Plugin Name: IPBan WordPress Integration
Plugin URI: https://ipban.com/
Description: Sends WordPress login success and failure events to IPBan using the IPBan custom log format.
Version: 1.1.0
Author: DigitalRuby (IPBan)
License: MIT

INSTRUCTIONS:
- Drop this file into wp-content/plugins/IPBan/IPBanWordpress.php (create the IPBan folder if it does not exist) and activate the plugin in wp-admin.
- IPBan will detect these lines automatically on Windows (C:/IPBanCustomLogs) and Linux (/var/log) using existing ipban.config entries.
- Create the log file so that only the web server account can write to it.
  Linux:   touch /var/log/ipbancustom_wordpress.log && chown www-data: /var/log/ipbancustom_wordpress.log && chmod 640 /var/log/ipbancustom_wordpress.log
  Windows: create C:/IPBanCustomLogs, see the icacls example above IPBanCustom_Windows in ipban.config.
- To log somewhere else, set the path in wp-config.php and add it to <PathAndMask> in ipban.override.config,
  use a path outside of the web root:
    define('IPBAN_WP_LOG_FILE', '/var/log/wordpress/ipbancustom_wordpress.log');
  The plugin folder is no longer used for logs, wp-content/plugins/IPBan/ipbancustom_wordpress.log can be deleted.
- If WordPress is behind a reverse proxy or CDN, set the proxy addresses and the header that proxy sets, in wp-config.php. Without this, the
  address of the proxy is logged, so whitelist it in IPBan until this is done.
    define('IPBAN_WP_TRUSTED_PROXIES', '10.0.0.5, 173.245.48.0/20, 2400:cb00::/32');
    define('IPBAN_WP_PROXY_HEADER', 'HTTP_CF_CONNECTING_IP'); // or HTTP_X_REAL_IP, or HTTP_X_FORWARDED_FOR (default)
- Log line format examples generated:
  2024-10-10 12:00:00Z, ipban failed login, ip address: 1.2.3.4, source: WordPress, user: admin
  2024-10-10 12:00:10Z, ipban success login, ip address: 1.2.3.4, source: WordPress, user: admin
*/

if (!defined('ABSPATH')) {
    exit; // Prevent direct access
}

/**
 * Check whether an ip address is in a comma separated list of ip addresses and cidr ranges.
 */
function ipban_wp_ip_in_list(string $ip, string $list): bool {
    $ipBytes = @inet_pton($ip);
    if ($ipBytes === false) {
        return false;
    }
    foreach (explode(',', $list) as $entry) {
        $parts = explode('/', trim($entry), 2);
        $rangeBytes = @inet_pton($parts[0]);
        if ($rangeBytes === false || strlen($rangeBytes) !== strlen($ipBytes)) {
            continue;
        }
        $maxBits = strlen($ipBytes) * 8;
        if (isset($parts[1]) && !ctype_digit($parts[1])) {
            continue;
        }
        $bits = isset($parts[1]) ? (int)$parts[1] : $maxBits;
        if ($bits > $maxBits) {
            continue;
        }
        $fullBytes = intdiv($bits, 8);
        if (substr($ipBytes, 0, $fullBytes) !== substr($rangeBytes, 0, $fullBytes)) {
            continue;
        }
        $extraBits = $bits % 8;
        if ($extraBits !== 0) {
            $mask = (0xFF << (8 - $extraBits)) & 0xFF;
            if ((ord($ipBytes[$fullBytes]) & $mask) !== (ord($rangeBytes[$fullBytes]) & $mask)) {
                continue;
            }
        }
        return true;
    }
    return false;
}

/**
 * Get remote ip address. Proxy headers are only used if the connection comes from a trusted proxy.
 */
function ipban_wp_get_remote_ip(): string {
    $remote = filter_var($_SERVER['REMOTE_ADDR'] ?? '', FILTER_VALIDATE_IP);
    if ($remote === false) {
        return '0.0.0.0';
    }
    $proxies = defined('IPBAN_WP_TRUSTED_PROXIES') ? (string)IPBAN_WP_TRUSTED_PROXIES : '';
    if (!ipban_wp_ip_in_list($remote, $proxies)) {
        return $remote;
    }
    $header = defined('IPBAN_WP_PROXY_HEADER') ? (string)IPBAN_WP_PROXY_HEADER : 'HTTP_X_FORWARDED_FOR';

    // each proxy appends to the end of the list, so read from the right and stop at the first address that is not a trusted proxy
    foreach (array_reverse(explode(',', (string)($_SERVER[$header] ?? ''))) as $part) {
        $ip = filter_var(trim($part), FILTER_VALIDATE_IP);
        if ($ip === false) {
            break;
        }
        if (!ipban_wp_ip_in_list($ip, $proxies)) {
            return $ip;
        }
    }
    return $remote;
}

/**
 * Format a user name for the log, spaces and commas are separators in the log format.
 */
function ipban_wp_clean_username(string $username): string {
    $user = preg_replace('/[\s,\p{Z}\p{C}]+/u', '_', $username);
    if ($user === null) {
        // not valid utf-8
        $user = preg_replace('/[^\x21-\x2B\x2D-\x7E]+/', '_', $username);
    }
    $user = substr((string)$user, 0, 128);
    return ($user === '' ? '-' : $user);
}

/**
 * Get the log file to write to.
 */
function ipban_wp_get_log_file(): string {
    if (defined('IPBAN_WP_LOG_FILE')) {
        return (string)IPBAN_WP_LOG_FILE;
    }
    if (PHP_OS_FAMILY === 'Windows') {
        $dir = 'C:/IPBanCustomLogs';
        if (!is_dir($dir)) { @mkdir($dir, 0750, true); }
        return $dir . '/ipban_wordpress.log';
    }
    return '/var/log/ipbancustom_wordpress.log';
}

/**
 * Write a line to IPBan custom log.
 * @param string $type 'failed' or 'success'
 * @param string $username Username (may be empty for failed attempts)
 */
function ipban_wp_write_line(string $type, string $username): void {
    $ip = ipban_wp_get_remote_ip();
    $source = 'WordPress';
    $timestamp = gmdate('Y-m-d H:i:s') . 'Z'; // UTC
    $user = ipban_wp_clean_username($username);
    $line = $timestamp . ', ipban ' . $type . ' login, ip address: ' . $ip . ', source: ' . $source . ', user: ' . $user . "\n";
    $file = ipban_wp_get_log_file();
    if (@file_put_contents($file, $line, FILE_APPEND | LOCK_EX) === false) {
        error_log('IPBan WordPress plugin cannot write to ' . $file . ', logins are NOT being sent to IPBan. See the instructions in IPBanWordpress.php.');
    }
}

/**
 * Failed login hook, WordPress also calls this for XML-RPC failures.
 * @param string $username The attempted username.
 */
function ipban_wp_login_failed($username): void {
    ipban_wp_write_line('failed', (string)$username);
}
add_action('wp_login_failed', 'ipban_wp_login_failed');

/**
 * Successful login hook.
 * @param string   $user_login Username.
 * @param WP_User  $user       User object.
 */
function ipban_wp_login_success(string $user_login, $user): void {
    ipban_wp_write_line('success', $user_login);
}
add_action('wp_login', 'ipban_wp_login_success', 10, 2);

/**
 * XML-RPC does not call the wp_login hook, so log its successful logins here. Failures are handled by wp_login_failed.
 */
function ipban_wp_authenticate($user, $username) {
    if (defined('XMLRPC_REQUEST') && XMLRPC_REQUEST && $user instanceof WP_User) {
        ipban_wp_write_line('success', (string)$username);
    }
    return $user;
}
add_filter('authenticate', 'ipban_wp_authenticate', 99, 2);

/**
 * Optional: REST API login attempts (e.g. via /wp-json/jwt-auth/v1/token). You can extend by adding specific action hooks here.
 */
// add_action('jwt_auth_failed', function($error){ ipban_wp_write_line('failed', '-'); });
// add_action('jwt_auth_valid_token_response', function($response){ if(isset($response['user'])) ipban_wp_write_line('success', $response['user']->user_login); });

/* End of IPBan WordPress Integration */
