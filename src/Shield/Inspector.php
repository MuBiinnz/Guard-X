<?php

declare(strict_types=1);

namespace GuardGo\Shield;

/**
 * Kontrak pemeriksa request.
 */
interface Inspector
{
    public function inspect(Request $request): Result;
}
