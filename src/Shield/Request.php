<?php

declare(strict_types=1);

namespace GuardGo\Shield;

/**
 * Representasi request yang sudah dibatasi ukurannya, siap diperiksa Engine.
 */
final class Request
{
    public const TARGET_PATH = 'path';
    public const TARGET_QUERY = 'query';
    public const TARGET_BODY = 'body';
    public const TARGET_COOKIE = 'cookie';
    public const TARGET_UA = 'ua';
    public const TARGET_REFERER = 'referer';
    public const TARGET_FILENAME = 'filename';

    public string $method;
    public string $uri;
    public string $path;
    public string $ip;
    public string $userAgent;
    public bool $loggedInCookie;

    /** @var list<array{target:string,key:string,value:string}> */
    public array $inputs;

    /** @var array<string,string> flattened query */
    public array $query;

    /** @var list<array{field:string,name:string,tmp:string}> */
    public array $files;

    /**
     * @param list<array{target:string,key:string,value:string}> $inputs
     * @param array<string,string> $query
     * @param list<array{field:string,name:string,tmp:string}> $files
     */
    public function __construct(
        string $method,
        string $uri,
        string $path,
        string $ip,
        string $userAgent,
        bool $loggedInCookie,
        array $inputs,
        array $query,
        array $files
    ) {
        $this->method = $method;
        $this->uri = $uri;
        $this->path = $path;
        $this->ip = $ip;
        $this->userAgent = $userAgent;
        $this->loggedInCookie = $loggedInCookie;
        $this->inputs = $inputs;
        $this->query = $query;
        $this->files = $files;
    }

    /**
     * Bangun request dari superglobal PHP.
     *
     * @param array<mixed> $server
     * @param array<mixed> $get
     * @param array<mixed> $post
     * @param array<mixed> $cookies
     * @param array<mixed> $files
     */
    public static function fromArrays(
        Config $config,
        IpResolver $ipResolver,
        array $server,
        array $get,
        array $post,
        array $cookies,
        array $files,
        ?string $rawBody = null
    ): self {
        $maxInputs = max(1, $config->int('max_inputs'));
        $maxValue = max(256, $config->int('max_value_bytes'));
        $skipKeys = array_map('strtolower', $config->stringList('skip_keys'));
        $skipCookiePrefixes = $config->stringList('skip_cookie_prefixes');

        $method = strtoupper(self::serverString($server, 'REQUEST_METHOD', 'GET'));
        $uri = self::serverString($server, 'REQUEST_URI', '/');
        $pathPart = parse_url($uri, PHP_URL_PATH);
        $path = is_string($pathPart) ? $pathPart : '/';
        $userAgent = (string) substr(self::serverString($server, 'HTTP_USER_AGENT', ''), 0, 1024);
        $referer = (string) substr(self::serverString($server, 'HTTP_REFERER', ''), 0, 2048);

        $inputs = [];
        $inputs[] = ['target' => self::TARGET_PATH, 'key' => 'path', 'value' => (string) substr($path, 0, 4096)];
        if ($userAgent !== '') {
            $inputs[] = ['target' => self::TARGET_UA, 'key' => 'user-agent', 'value' => $userAgent];
        }
        if ($referer !== '') {
            $inputs[] = ['target' => self::TARGET_REFERER, 'key' => 'referer', 'value' => $referer];
        }

        $query = [];
        self::flatten($get, '', $query, 0, $maxInputs);
        foreach ($query as $key => $value) {
            $inputs[] = ['target' => self::TARGET_QUERY, 'key' => $key, 'value' => (string) substr($value, 0, $maxValue)];
            $inputs[] = ['target' => self::TARGET_QUERY, 'key' => $key . '#key', 'value' => $key];
        }

        $body = [];
        self::flatten($post, '', $body, 0, $maxInputs);
        if ($rawBody !== null && $rawBody !== '' && $body === []) {
            $decoded = json_decode($rawBody, true);
            if (is_array($decoded)) {
                self::flatten($decoded, '', $body, 0, $maxInputs);
            } else {
                $body['raw_body'] = $rawBody;
            }
        }
        foreach ($body as $key => $value) {
            if (in_array(strtolower(self::baseKey($key)), $skipKeys, true)) {
                continue;
            }
            $inputs[] = ['target' => self::TARGET_BODY, 'key' => $key, 'value' => (string) substr($value, 0, $maxValue)];
            $inputs[] = ['target' => self::TARGET_BODY, 'key' => $key . '#key', 'value' => $key];
        }

        $loggedIn = false;
        $cookieCount = 0;
        foreach ($cookies as $name => $value) {
            $name = (string) $name;
            if (strncmp($name, 'wordpress_logged_in_', 20) === 0) {
                $loggedIn = true;
            }
            if (self::hasPrefix($name, $skipCookiePrefixes) || !is_string($value)) {
                continue;
            }
            if (++$cookieCount > 50) {
                break;
            }
            $inputs[] = ['target' => self::TARGET_COOKIE, 'key' => $name, 'value' => (string) substr($value, 0, 4096)];
        }

        $fileList = [];
        foreach ($files as $field => $file) {
            if (!is_array($file) || !isset($file['name'])) {
                continue;
            }
            $names = self::leaves($file['name']);
            $tmps = self::leaves($file['tmp_name'] ?? '');
            foreach ($names as $index => $name) {
                if ($name === '' || count($fileList) >= 50) {
                    continue;
                }
                $name = (string) substr($name, 0, 512);
                $fileList[] = ['field' => (string) $field, 'name' => $name, 'tmp' => $tmps[$index] ?? ''];
                $inputs[] = ['target' => self::TARGET_FILENAME, 'key' => (string) $field, 'value' => $name];
            }
        }

        return new self(
            $method,
            (string) substr($uri, 0, 4096),
            $path,
            $ipResolver->resolve($server),
            $userAgent,
            $loggedIn,
            $inputs,
            $query,
            $fileList
        );
    }

    /**
     * Ambil body mentah hanya untuk request JSON berukuran wajar.
     *
     * @param array<mixed> $server
     */
    public static function readJsonBody(array $server, int $maxBytes): ?string
    {
        $type = strtolower(self::serverString($server, 'CONTENT_TYPE', ''));
        if (strpos($type, 'json') === false) {
            return null;
        }
        $length = (int) self::serverString($server, 'CONTENT_LENGTH', '0');
        if ($length <= 0 || $length > $maxBytes) {
            return null;
        }
        $raw = @file_get_contents('php://input', false, null, 0, $maxBytes);
        return is_string($raw) ? $raw : null;
    }

    public function isAdminEditorContext(): bool
    {
        if (!$this->loggedInCookie) {
            return false;
        }
        if (preg_match('~/wp-admin/(post|post-new|admin-ajax|async-upload|admin-post|customize|options|widgets|nav-menus|admin)\.php$~', $this->path) === 1) {
            return true;
        }
        if (strpos($this->path, '/wp-json/') !== false) {
            return true;
        }
        return isset($this->query['rest_route']);
    }

    /**
     * @param array<mixed> $server
     */
    private static function serverString(array $server, string $key, string $default): string
    {
        $value = $server[$key] ?? null;
        return is_string($value) ? $value : $default;
    }

    /**
     * @param array<mixed> $data
     * @param array<string,string> $out
     */
    private static function flatten(array $data, string $prefix, array &$out, int $depth, int $maxInputs): void
    {
        foreach ($data as $key => $value) {
            if (count($out) >= $maxInputs) {
                return;
            }
            $name = $prefix === '' ? (string) $key : $prefix . '[' . $key . ']';
            if (is_array($value)) {
                if ($depth < 8) {
                    self::flatten($value, $name, $out, $depth + 1, $maxInputs);
                }
                continue;
            }
            if (is_string($value)) {
                $out[$name] = $value;
            } elseif (is_int($value) || is_float($value)) {
                $out[$name] = (string) $value;
            } elseif (is_bool($value)) {
                $out[$name] = $value ? '1' : '0';
            }
        }
    }

    /**
     * Ratakan nilai (bisa array bersarang dari $_FILES) menjadi daftar string.
     *
     * @param mixed $value
     * @return list<string>
     */
    private static function leaves($value): array
    {
        if (!is_array($value)) {
            return [is_string($value) ? $value : ''];
        }
        $out = [];
        array_walk_recursive(
            $value,
            static function ($leaf) use (&$out): void {
                $out[] = is_string($leaf) ? $leaf : '';
            }
        );
        return $out;
    }

    private static function baseKey(string $key): string
    {
        $pos = strpos($key, '[');
        return $pos === false ? $key : (string) substr($key, 0, $pos);
    }

    /**
     * @param list<string> $prefixes
     */
    private static function hasPrefix(string $name, array $prefixes): bool
    {
        foreach ($prefixes as $prefix) {
            if (strncmp($name, $prefix, strlen($prefix)) === 0) {
                return true;
            }
        }
        return false;
    }
}
