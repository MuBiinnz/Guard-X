<?php

declare(strict_types=1);

namespace GuardGo\Shield;

/**
 * Keputusan Shield untuk satu request.
 */
final class Outcome
{
    public const ALLOW = 'allow';
    public const BLOCKED = 'blocked';
    public const WOULD_BLOCK = 'would_block';

    public string $action;
    public string $reference;
    public string $reason;
    public ?Result $result;

    public function __construct(string $action, string $reference = '', string $reason = '', ?Result $result = null)
    {
        $this->action = $action;
        $this->reference = $reference;
        $this->reason = $reason;
        $this->result = $result;
    }

    public static function allow(?Result $result = null): self
    {
        return new self(self::ALLOW, '', '', $result);
    }
}
