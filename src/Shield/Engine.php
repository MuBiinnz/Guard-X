<?php

declare(strict_types=1);

namespace GuardGo\Shield;

/**
 * Mesin deteksi: mencocokkan setiap input request dengan aturan, lalu
 * menjumlahkan skor. Setiap aturan hanya dihitung sekali per request.
 */
final class Engine implements Inspector
{
    /** Kategori yang dilonggarkan untuk body editor admin (HTML sah). */
    private const ADMIN_RELAXED_CATEGORIES = ['xss', 'rce'];

    /** Target yang selalu diperiksa walau berupa satu token biasa. */
    private const ALWAYS_INSPECT = [Request::TARGET_PATH, Request::TARGET_UA, Request::TARGET_FILENAME];

    private RuleSet $rules;
    private Normalizer $normalizer;
    private int $threshold;

    public function __construct(RuleSet $rules, Normalizer $normalizer, int $threshold = 10)
    {
        $this->rules = $rules;
        $this->normalizer = $normalizer;
        $this->threshold = max(1, $threshold);
    }

    public function inspect(Request $request): Result
    {
        $result = new Result();
        $relaxed = $request->isAdminEditorContext();
        $stopAt = $this->threshold * 3;

        $this->contextChecks($request, $result);

        foreach ($request->inputs as $input) {
            $target = $input['target'];
            $normalized = $this->normalizer->normalize($input['value']);
            if (!in_array($target, self::ALWAYS_INSPECT, true) && Normalizer::isPlainText($normalized)) {
                continue;
            }
            foreach ($this->rules->all() as $rule) {
                if ($result->has($rule->id) || !$rule->appliesTo($target)) {
                    continue;
                }
                if ($relaxed && $target === Request::TARGET_BODY && in_array($rule->category, self::ADMIN_RELAXED_CATEGORIES, true)) {
                    continue;
                }
                if (preg_match($rule->pattern, $normalized) === 1) {
                    $result->add($rule->id, $rule->category, $rule->score, $target, $input['key'], $input['value'], $rule->recon, $rule->ban);
                }
            }
            if ($result->score >= $stopAt) {
                break;
            }
        }

        $this->inspectUploads($request, $result);

        return $result;
    }

    /**
     * Pemeriksaan yang butuh konteks request, bukan sekadar pola teks.
     */
    private function contextChecks(Request $request, Result $result): void
    {
        if ($request->loggedInCookie) {
            return;
        }
        $isAdminPath = strpos($request->path, '/wp-admin/') !== false;

        $author = $request->query['author'] ?? null;
        if (!$isAdminPath && is_string($author) && $author !== '' && ctype_digit($author)) {
            $result->add('recon-author-enum', 'recon', 10, Request::TARGET_QUERY, 'author', $author, true, false);
        }

        $restRoute = $request->query['rest_route'] ?? '';
        $isUsersRoute = preg_match('~/wp-json/wp/v2/users(/|$)~', strtolower($request->path)) === 1
            || preg_match('~^/wp/v2/users(/|$)~', strtolower($restRoute)) === 1;
        if ($isUsersRoute && $request->method === 'GET') {
            $result->add('recon-rest-users', 'recon', 10, Request::TARGET_PATH, 'path', $request->path, true, false);
        }
    }

    /**
     * Periksa isi awal file yang diunggah: kode PHP di dalam "gambar" adalah
     * pola webshell yang paling umum.
     */
    private function inspectUploads(Request $request, Result $result): void
    {
        foreach ($request->files as $file) {
            if ($result->has('upload-php-content')) {
                return;
            }
            $tmp = $file['tmp'];
            if ($tmp === '' || !is_file($tmp) || !is_readable($tmp)) {
                continue;
            }
            $head = @file_get_contents($tmp, false, null, 0, 8192);
            if (!is_string($head) || $head === '') {
                continue;
            }
            if (preg_match('~<\?php\b|<\?=|__halt_compiler\s*\(~i', $head) === 1) {
                $result->add('upload-php-content', 'upload', 10, 'upload', $file['field'], $file['name']);
            }
        }
    }
}
