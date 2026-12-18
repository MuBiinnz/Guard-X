<?php

/**
 * Aturan dasar Shield Guard Go (dibawa bersama plugin).
 *
 * Fase berikutnya: aturan terbaru dan virtual patch dikirim dari server pusat
 * dan ditandatangani. Aturan di file ini menjadi cadangan lokal.
 *
 * Semua pola dicocokkan pada input yang sudah dinormalisasi (huruf kecil,
 * URL/entitas HTML ter-decode, komentar SQL dibuang, spasi dirapatkan).
 *
 * Skor: 10 = cukup untuk memblokir sendiri. Skor lebih kecil hanya memblokir
 * bila digabung dengan temuan lain dalam request yang sama.
 *
 * @package GuardGo
 */

declare(strict_types=1);

$params = ['query', 'body', 'cookie'];
$paramsNoCookie = ['query', 'body'];

return [
    // --- SQL injection -----------------------------------------------------
    [
        'id' => 'sqli-union-select',
        'category' => 'sqli',
        'score' => 10,
        'targets' => $params,
        'pattern' => '~\bunion\b[\s(]+(all\s+|distinct\s+)?\(?\s*select\b~',
    ],
    [
        'id' => 'sqli-quote-tautology',
        'category' => 'sqli',
        'score' => 10,
        'targets' => $params,
        'pattern' => '~[\'"`)]\s*(or|and|xor|\|\||&&)\s*\(?\s*[\'"`]?(\w+)[\'"`]?\s*(=|<=>|like)\s*[\'"`]?\2\b~',
    ],
    [
        'id' => 'sqli-numeric-tautology',
        'category' => 'sqli',
        'score' => 10,
        'targets' => $params,
        'pattern' => '~(^|[\s(\'"`])(or|and)\s+(\d+)\s*=\s*\3\s*(--|#|$|\))~',
    ],
    [
        'id' => 'sqli-time-based',
        'category' => 'sqli',
        'score' => 10,
        'targets' => $params,
        'pattern' => '~\b(sleep|pg_sleep)\s*\(\s*\d|\bbenchmark\s*\(\s*\d+\s*,|\bwaitfor\s+delay\s+[\'"]~',
    ],
    [
        'id' => 'sqli-error-based',
        'category' => 'sqli',
        'score' => 10,
        'targets' => $params,
        'pattern' => '~\b(extractvalue|updatexml)\s*\(|\bexp\s*\(\s*\~\s*\(~',
    ],
    [
        'id' => 'sqli-file-access',
        'category' => 'sqli',
        'score' => 10,
        'targets' => $params,
        'pattern' => '~\bload_file\s*\(|\binto\s+(out|dump)file\b~',
    ],
    [
        'id' => 'sqli-schema-probe',
        'category' => 'sqli',
        'score' => 10,
        'targets' => $params,
        'pattern' => '~\bfrom\s+(information_schema|mysql\.user|pg_catalog|sys\.)~',
    ],
    [
        'id' => 'sqli-stacked-ddl',
        'category' => 'sqli',
        'score' => 10,
        'targets' => $params,
        'pattern' => '~;\s*(drop|truncate|alter)\s+(table|database)\b~',
    ],
    [
        'id' => 'sqli-stacked-dml',
        'category' => 'sqli',
        'score' => 6,
        'targets' => $params,
        'pattern' => '~[\'"]\s*;\s*(insert\s+into|delete\s+from|update\s+\w+\s+set)\b~',
    ],
    [
        'id' => 'sqli-comment-terminator',
        'category' => 'sqli',
        'score' => 10,
        'targets' => $paramsNoCookie,
        'pattern' => '~[\'"]\s*\)*\s*(--(\s|$)|#\s*$|;\s*--)~',
    ],
    [
        'id' => 'sqli-hex-blob',
        'category' => 'sqli',
        'score' => 3,
        'targets' => $params,
        'pattern' => '~\b0x[0-9a-f]{16,}\b~',
    ],
    [
        'id' => 'sqli-concat-select',
        'category' => 'sqli',
        'score' => 8,
        'targets' => $params,
        'pattern' => '~\b(group_)?concat(_ws)?\s*\(.{0,200}\b(select|user\(\)|version\(\)|database\(\)|@@)~',
    ],

    // --- Cross-site scripting ---------------------------------------------
    [
        'id' => 'xss-script-tag',
        'category' => 'xss',
        'score' => 10,
        'targets' => array_merge($paramsNoCookie, ['referer', 'path']),
        'pattern' => '~<\s*/?\s*script\b~',
    ],
    [
        'id' => 'xss-event-handler',
        'category' => 'xss',
        'score' => 10,
        'targets' => array_merge($paramsNoCookie, ['referer']),
        'pattern' => '~<[a-z][^>]*[\s/"\'](on[a-z]{3,})\s*=~',
    ],
    [
        'id' => 'xss-js-uri',
        'category' => 'xss',
        'score' => 6,
        'targets' => $paramsNoCookie,
        'pattern' => '~(^|[\s"\'=(])(javascript|vbscript|livescript)\s*:~',
    ],
    [
        'id' => 'xss-dangerous-tag',
        'category' => 'xss',
        'score' => 6,
        'targets' => $paramsNoCookie,
        'pattern' => '~<\s*(iframe|frame|object|embed|applet|svg|math|base|meta|link)\b~',
    ],
    [
        'id' => 'xss-data-html',
        'category' => 'xss',
        'score' => 10,
        'targets' => $paramsNoCookie,
        'pattern' => '~data\s*:\s*(text/html|image/svg\+xml|application/x?html)~',
    ],
    [
        'id' => 'xss-dom-sink',
        'category' => 'xss',
        'score' => 5,
        'targets' => $paramsNoCookie,
        'pattern' => '~\bdocument\s*\.\s*(cookie|domain|write)|\bwindow\s*\.\s*location\b|\b(alert|prompt|confirm)\s*\(\s*[\'"\d`)]~',
    ],

    // --- Path traversal, LFI, RFI ------------------------------------------
    [
        'id' => 'lfi-sensitive-target',
        'category' => 'lfi',
        'score' => 10,
        'targets' => array_merge($params, ['path']),
        'pattern' => '~(\.\.[/\\\\]).{0,200}(etc/(passwd|shadow|hosts|group)|wp-config\.php|proc/self/|win\.ini|boot\.ini|\.env\b|\.htaccess)~',
    ],
    [
        'id' => 'lfi-deep-traversal',
        'category' => 'lfi',
        'score' => 8,
        'targets' => array_merge($params, ['path']),
        'pattern' => '~(\.\.[/\\\\]){3,}~',
    ],
    [
        'id' => 'lfi-absolute-system-file',
        'category' => 'lfi',
        'score' => 8,
        'targets' => $params,
        'pattern' => '~(^|[\s=\'"])/(etc/(passwd|shadow)|proc/self/(environ|fd|cmdline))~',
    ],
    [
        'id' => 'lfi-stream-wrapper',
        'category' => 'lfi',
        'score' => 10,
        'targets' => $params,
        'pattern' => '~\b(php|phar|expect|zip|glob|ogg|rar|ssh2)://~',
    ],
    [
        'id' => 'lfi-data-wrapper',
        'category' => 'lfi',
        'score' => 8,
        'targets' => $params,
        'pattern' => '~\bdata://|\bfile://~',
    ],

    // --- Remote code execution ---------------------------------------------
    [
        'id' => 'rce-php-tag',
        'category' => 'rce',
        'score' => 6,
        'targets' => $paramsNoCookie,
        'pattern' => '~<\?(php\b|=)~',
    ],
    [
        'id' => 'rce-php-exec-function',
        'category' => 'rce',
        'score' => 8,
        'targets' => $params,
        'pattern' => '~\b(system|shell_exec|passthru|proc_open|popen|pcntl_exec|assert|create_function|call_user_func(_array)?)\s*\(~',
    ],
    [
        'id' => 'rce-php-eval',
        'category' => 'rce',
        'score' => 6,
        'targets' => $params,
        'pattern' => '~\beval\s*\(~',
    ],
    [
        'id' => 'rce-php-obfuscation',
        'category' => 'rce',
        'score' => 5,
        'targets' => $params,
        'pattern' => '~\b(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(~',
    ],
    [
        'id' => 'rce-shell-command',
        'category' => 'rce',
        'score' => 8,
        'targets' => $params,
        'pattern' => '~(;|\||`|\$\(|&&)\s*(cat|wget|curl|nc|ncat|bash|sh|zsh|python[23]?|perl|php|chmod|rm|uname|id|whoami|ping|nslookup)\b[^a-z]~',
    ],
    [
        'id' => 'rce-download-execute',
        'category' => 'rce',
        'score' => 10,
        'targets' => $params,
        'pattern' => '~\$\(\s*(wget|curl|cat|bash|sh|nc|python[23]?|perl|php|id|whoami|uname)\b|\b(wget|curl)\s+\S+.{0,60}\|\s*(ba|z|da)?sh\b~',
    ],
    [
        'id' => 'rce-shell-binary',
        'category' => 'rce',
        'score' => 10,
        'targets' => $params,
        'pattern' => '~/(bin|usr/bin)/(ba|z|da)?sh\b|/bin/(nc|busybox)\b~',
    ],
    [
        'id' => 'rce-jndi',
        'category' => 'rce',
        'score' => 10,
        'targets' => array_merge($params, ['ua', 'referer', 'path']),
        'pattern' => '~\$\{\s*(jndi|\$\{|lower:|upper:|env:)~',
    ],
    [
        'id' => 'rce-php-object-injection',
        'category' => 'rce',
        'score' => 10,
        'targets' => $params,
        'pattern' => '~(^|[;{])o:\d+:"[a-z_\\\\][a-z0-9_\\\\]*":\d+:\{~',
    ],

    // --- Upload berbahaya --------------------------------------------------
    [
        'id' => 'upload-executable-extension',
        'category' => 'upload',
        'score' => 10,
        'targets' => ['filename'],
        'pattern' => '~\.(php[0-9]?|phtml|phar|pht|phps|pgif|shtml|cgi|pl|asp|aspx|jsp|jspx|sh|htaccess|user\.ini)(\s|\.|$)~',
    ],
    [
        'id' => 'upload-traversal-name',
        'category' => 'upload',
        'score' => 10,
        'targets' => ['filename'],
        'pattern' => '~\.\.[/\\\\]~',
    ],

    // --- Pengintaian (recon) ------------------------------------------------
    [
        'id' => 'recon-sensitive-file',
        'category' => 'recon',
        'score' => 10,
        'recon' => true,
        'ban' => true,
        'targets' => ['path'],
        'pattern' => '~/(\.env(\.[a-z0-9_]+)?|\.git/|\.svn/|\.hg/|\.ds_store|\.htpasswd|\.aws/|\.ssh/|wp-config\.(php)?[._\~-]?(bak|old|orig|save|swp|txt|dist|backup|copy|1)\b|wp-config\.php\~|phpinfo\.php|adminer(-[0-9.]+)?\.php|vendor/phpunit/|(backup|db|dump|database|wordpress)\.(sql|sql\.gz|zip|tar|tar\.gz|tgz)$|\.vscode/|\.idea/)~',
    ],
    [
        'id' => 'recon-scanner-agent',
        'category' => 'recon',
        'score' => 10,
        'recon' => true,
        'ban' => true,
        'targets' => ['ua'],
        'pattern' => '~(sqlmap|nikto|wpscan|nuclei|acunetix|nessus|masscan|zgrab|dirbuster|gobuster|feroxbuster|ffuf|wfuzz|havij|netsparker|jaeles|whatweb|openvas|zmeu|morfeus|w3af)~',
    ],
    [
        'id' => 'recon-direct-config',
        'category' => 'recon',
        'score' => 10,
        'recon' => true,
        'targets' => ['path'],
        'pattern' => '~/(wp-config\.php|xmlrpc\.php\.bak|install\.php\.bak|wp-admin/install\.php\.bak|\.user\.ini|php\.ini|error_log|debug\.log)$~',
    ],
];
