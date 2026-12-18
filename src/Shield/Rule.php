<?php

declare(strict_types=1);

namespace GuardGo\Shield;

/**
 * Satu aturan deteksi yang sudah divalidasi.
 */
final class Rule
{
    public string $id;
    public string $category;
    public int $score;
    /** @var list<string> */
    public array $targets;
    public string $pattern;
    public bool $recon;
    public bool $ban;

    /**
     * @param list<string> $targets
     */
    public function __construct(
        string $id,
        string $category,
        int $score,
        array $targets,
        string $pattern,
        bool $recon = false,
        bool $ban = false
    ) {
        $this->id = $id;
        $this->category = $category;
        $this->score = $score;
        $this->targets = $targets;
        $this->pattern = $pattern;
        $this->recon = $recon;
        $this->ban = $ban;
    }

    /**
     * Buat aturan dari array; kembalikan null bila tidak valid sehingga satu
     * aturan rusak tidak mematikan seluruh Shield.
     *
     * @param mixed $data
     */
    public static function fromArray($data): ?self
    {
        if (!is_array($data)) {
            return null;
        }
        $id = $data['id'] ?? null;
        $category = $data['category'] ?? null;
        $score = $data['score'] ?? null;
        $pattern = $data['pattern'] ?? null;
        $targets = $data['targets'] ?? null;
        if (!is_string($id) || $id === '' || !is_string($category) || !is_int($score) || !is_string($pattern) || !is_array($targets)) {
            return null;
        }
        $cleanTargets = [];
        foreach ($targets as $target) {
            if (is_string($target)) {
                $cleanTargets[] = $target;
            }
        }
        if ($cleanTargets === [] || $score < 0 || $score > 100) {
            return null;
        }
        if (@preg_match($pattern, '') === false) {
            return null;
        }
        return new self(
            $id,
            $category,
            $score,
            $cleanTargets,
            $pattern,
            ($data['recon'] ?? false) === true,
            ($data['ban'] ?? false) === true
        );
    }

    public function appliesTo(string $target): bool
    {
        return in_array($target, $this->targets, true);
    }
}
