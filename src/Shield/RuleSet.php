<?php

declare(strict_types=1);

namespace GuardGo\Shield;

/**
 * Kumpulan aturan aktif.
 */
final class RuleSet
{
    /** @var list<Rule> */
    private array $rules;

    /** @var list<string> */
    private array $invalid;

    /**
     * @param list<Rule> $rules
     * @param list<string> $invalid
     */
    public function __construct(array $rules, array $invalid = [])
    {
        $this->rules = $rules;
        $this->invalid = $invalid;
    }

    /**
     * @param list<string> $disabled
     */
    public static function fromFile(string $file, array $disabled = []): self
    {
        if (!is_file($file)) {
            return new self([]);
        }
        $data = include $file;
        return self::fromArray(is_array($data) ? $data : [], $disabled);
    }

    /**
     * @param array<mixed> $data
     * @param list<string> $disabled
     */
    public static function fromArray(array $data, array $disabled = []): self
    {
        $rules = [];
        $invalid = [];
        $seen = [];
        foreach ($data as $index => $item) {
            $rule = Rule::fromArray($item);
            if ($rule === null) {
                $invalid[] = is_array($item) && isset($item['id']) && is_string($item['id']) ? $item['id'] : '#' . $index;
                continue;
            }
            if (isset($seen[$rule->id]) || in_array($rule->id, $disabled, true)) {
                continue;
            }
            $seen[$rule->id] = true;
            $rules[] = $rule;
        }
        return new self($rules, $invalid);
    }

    /**
     * @return list<Rule>
     */
    public function all(): array
    {
        return $this->rules;
    }

    /**
     * @return list<string>
     */
    public function invalid(): array
    {
        return $this->invalid;
    }

    public function count(): int
    {
        return count($this->rules);
    }
}
