<?php

declare(strict_types=1);

namespace GuardGo\Shield;

/**
 * Hasil pemeriksaan satu request.
 */
final class Result
{
    public int $score = 0;
    public bool $recon = false;
    public bool $ban = false;

    /** @var list<array{rule:string,category:string,score:int,target:string,key:string,sample:string}> */
    public array $matches = [];

    /** @var array<string,true> */
    private array $matchedIds = [];

    public function has(string $ruleId): bool
    {
        return isset($this->matchedIds[$ruleId]);
    }

    public function add(
        string $ruleId,
        string $category,
        int $score,
        string $target,
        string $key,
        string $sample,
        bool $recon = false,
        bool $ban = false
    ): void {
        if ($this->has($ruleId)) {
            return;
        }
        $this->matchedIds[$ruleId] = true;
        $this->score += $score;
        $this->recon = $this->recon || $recon;
        $this->ban = $this->ban || $ban;
        $this->matches[] = [
            'rule' => $ruleId,
            'category' => $category,
            'score' => $score,
            'target' => $target,
            'key' => substr($key, 0, 120),
            'sample' => self::sample($sample),
        ];
    }

    public function isMalicious(int $threshold): bool
    {
        return $this->score >= $threshold;
    }

    /**
     * @return list<string>
     */
    public function ruleIds(): array
    {
        return array_keys($this->matchedIds);
    }

    private static function sample(string $value): string
    {
        $value = (string) preg_replace('~[\x00-\x1F\x7F]~', ' ', $value);
        if (function_exists('mb_substr')) {
            return mb_substr($value, 0, 200, 'UTF-8');
        }
        return substr($value, 0, 200);
    }
}
