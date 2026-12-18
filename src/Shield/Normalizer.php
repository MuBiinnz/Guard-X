<?php

declare(strict_types=1);

namespace GuardGo\Shield;

/**
 * Menyamakan bentuk input sebelum dicocokkan dengan aturan, agar trik
 * encoding ganda, entitas HTML, komentar SQL, dan huruf besar-kecil tidak
 * bisa dipakai untuk lolos.
 */
final class Normalizer
{
    private int $maxLength;

    public function __construct(int $maxLength = 65536)
    {
        $this->maxLength = $maxLength;
    }

    public function normalize(string $value): string
    {
        if (strlen($value) > $this->maxLength) {
            $value = substr($value, 0, $this->maxLength);
        }
        for ($i = 0; $i < 3; $i++) {
            if (strpos($value, '%') === false) {
                break;
            }
            $decoded = rawurldecode($value);
            if ($decoded === $value) {
                break;
            }
            $value = $decoded;
        }
        if (strpos($value, '&') !== false) {
            $value = html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        }
        $value = str_replace("\0", '', $value);
        if (strpos($value, '/*') !== false) {
            $value = (string) preg_replace('~/\*!\d*(.*?)\*/~s', ' $1 ', $value);
            $value = (string) preg_replace('~/\*.*?\*/~s', ' ', $value);
        }
        $value = strtolower($value);
        $collapsed = preg_replace('~\s+~', ' ', $value);
        return is_string($collapsed) ? $collapsed : $value;
    }

    /**
     * Satu token tanpa spasi yang hanya berisi huruf, angka, dan tanda baca
     * aman tidak bisa membentuk serangan, jadi tidak perlu dicocokkan dengan
     * aturan. Nilai berspasi tetap diperiksa karena serangan seperti
     * "union select" hanya terdiri dari kata biasa.
     */
    public static function isPlainText(string $normalized): bool
    {
        if ($normalized === '') {
            return true;
        }
        return preg_match('~^[\p{L}\p{N}_.,@\-]*$~u', $normalized) === 1;
    }
}
