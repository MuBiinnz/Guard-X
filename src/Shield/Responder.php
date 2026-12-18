<?php

declare(strict_types=1);

namespace GuardGo\Shield;

/**
 * Cara Shield menolak request. Dipisah agar bisa diuji tanpa exit().
 */
interface Responder
{
    public function block(string $reference): void;
}
