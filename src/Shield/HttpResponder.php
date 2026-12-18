<?php

declare(strict_types=1);

namespace GuardGo\Shield;

/**
 * Kirim halaman 403 minimal lalu hentikan eksekusi.
 */
final class HttpResponder implements Responder
{
    public function block(string $reference): void
    {
        $reference = preg_replace('~[^a-f0-9]~', '', $reference) ?? '';
        if (!headers_sent()) {
            http_response_code(403);
            header('Content-Type: text/html; charset=UTF-8');
            header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
            header('X-Content-Type-Options: nosniff');
            header('X-Frame-Options: DENY');
            header('Referrer-Policy: no-referrer');
        }
        echo '<!DOCTYPE html><html lang="id"><head><meta charset="utf-8">'
            . '<meta name="robots" content="noindex,nofollow">'
            . '<meta name="viewport" content="width=device-width,initial-scale=1">'
            . '<title>Akses ditolak</title>'
            . '<style>body{font-family:system-ui,sans-serif;max-width:560px;margin:12vh auto;padding:0 20px;color:#1d2327}'
            . 'h1{font-size:22px}p{line-height:1.6}code{background:#f0f0f1;padding:2px 6px;border-radius:4px}</style>'
            . '</head><body><h1>Akses ditolak</h1>'
            . '<p>Permintaan Anda diblokir oleh sistem keamanan situs ini.</p>'
            . '<p>Bila Anda merasa ini keliru, hubungi pengelola situs dan sertakan kode referensi berikut:</p>'
            . '<p><code>' . $reference . '</code></p>'
            . '<p style="color:#646970;font-size:13px">Dilindungi oleh Guard Go</p>'
            . '</body></html>';
        exit;
    }
}
