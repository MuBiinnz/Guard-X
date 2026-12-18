<?php

declare(strict_types=1);

namespace GuardGo\Shield;

use GuardGo\Store\EventLog;
use GuardGo\Store\FileStore;

/**
 * Pengatur alur Shield: blokir IP, pemeriksaan request, mode belajar, dan
 * respons. Seluruh alur bersifat fail-open: error internal tidak pernah
 * membuat situs pelanggan berhenti melayani pengunjung.
 */
final class Shield
{
    private Config $config;
    private Inspector $inspector;
    private FileStore $store;
    private EventLog $log;
    private Responder $responder;

    public function __construct(Config $config, Inspector $inspector, FileStore $store, EventLog $log, Responder $responder)
    {
        $this->config = $config;
        $this->inspector = $inspector;
        $this->store = $store;
        $this->log = $log;
        $this->responder = $responder;
    }

    /**
     * Jalankan Shield untuk satu request. Blokir lewat Responder bila perlu.
     */
    public function run(Request $request, int $now): Outcome
    {
        try {
            $outcome = $this->handle($request, $now);
        } catch (\Throwable $error) {
            $this->safeLog(
                [
                    'action' => 'error',
                    'message' => substr($error->getMessage(), 0, 300),
                    'where' => basename($error->getFile()) . ':' . $error->getLine(),
                    'ip' => $request->ip,
                    'uri' => $request->uri,
                ],
                $now
            );
            return Outcome::allow();
        }
        if ($outcome->action === Outcome::BLOCKED) {
            $this->responder->block($outcome->reference);
        }
        return $outcome;
    }

    public function handle(Request $request, int $now): Outcome
    {
        $started = microtime(true);
        $mode = $this->config->effectiveMode($now);
        if ($mode === Config::MODE_OFF) {
            return Outcome::allow();
        }
        if (IpResolver::inAnyRange($request->ip, $this->config->stringList('ip_whitelist'))) {
            return Outcome::allow();
        }
        $enforce = $mode === Config::MODE_ENFORCE;

        $block = $this->store->blocked($request->ip, $now);
        if ($block !== null) {
            $manual = strncmp($block['reason'], 'manual', 6) === 0;
            if ($enforce || $manual) {
                $reference = self::reference();
                if ($this->store->hit('log:ipblock:' . $request->ip, 60, $now) === 1) {
                    $this->safeLog($this->event('ip_blocked', $request, $reference, null, ['reason' => $block['reason'], 'until' => $block['until']]), $now);
                }
                return new Outcome(Outcome::BLOCKED, $reference, 'ip:' . $block['reason']);
            }
        }

        $result = $this->inspector->inspect($request);
        if ($result->score === 0) {
            return Outcome::allow($result);
        }

        $elapsed = (int) round((microtime(true) - $started) * 1000000);
        if (!$result->isMalicious($this->config->int('block_threshold'))) {
            if ($this->store->hit('log:suspicious:' . $request->ip, 60, $now) <= 5) {
                $this->safeLog($this->event('suspicious', $request, '', $result, ['us' => $elapsed]), $now);
            }
            return Outcome::allow($result);
        }

        $reference = self::reference();
        if (!$enforce) {
            $this->safeLog($this->event('would_block', $request, $reference, $result, ['mode' => $mode, 'us' => $elapsed]), $now);
            return new Outcome(Outcome::WOULD_BLOCK, $reference, 'learning', $result);
        }

        $banned = $this->applyRecon($request, $result, $now);
        $this->safeLog($this->event('blocked', $request, $reference, $result, ['ip_banned' => $banned, 'us' => $elapsed]), $now);
        return new Outcome(Outcome::BLOCKED, $reference, 'rules', $result);
    }

    /**
     * Pengintaian: pola berkeyakinan tinggi langsung memblokir IP; pola
     * lain memblokir IP setelah beberapa kali dalam jendela waktu.
     */
    private function applyRecon(Request $request, Result $result, int $now): bool
    {
        if (!$result->recon) {
            return false;
        }
        $ruleIds = $result->ruleIds();
        $first = $ruleIds[0] ?? 'recon';
        $until = $now + max(60, $this->config->int('recon_block'));
        if ($result->ban) {
            return $this->store->blockIp($request->ip, $until, 'recon:' . $first, $now);
        }
        $hits = $this->store->hit('recon:' . $request->ip, max(60, $this->config->int('recon_window')), $now);
        if ($hits >= max(1, $this->config->int('recon_hits'))) {
            return $this->store->blockIp($request->ip, $until, 'recon:' . $first, $now);
        }
        return false;
    }

    /**
     * @param array<string,mixed> $extra
     * @return array<string,mixed>
     */
    private function event(string $action, Request $request, string $reference, ?Result $result, array $extra = []): array
    {
        $event = [
            'action' => $action,
            'ref' => $reference,
            'ip' => $request->ip,
            'method' => $request->method,
            'uri' => substr($request->uri, 0, 300),
            'ua' => substr($request->userAgent, 0, 200),
        ];
        if ($result !== null) {
            $event['score'] = $result->score;
            $event['rules'] = $result->ruleIds();
            $event['matches'] = array_slice($result->matches, 0, 5);
        }
        return array_merge($event, $extra);
    }

    /**
     * @param array<string,mixed> $event
     */
    private function safeLog(array $event, int $now): void
    {
        try {
            $this->log->write($event, $now);
        } catch (\Throwable $ignored) {
            // Log gagal tidak boleh mengganggu situs.
        }
    }

    public static function reference(): string
    {
        try {
            return bin2hex(random_bytes(6));
        } catch (\Exception $e) {
            return substr(sha1(uniqid('', true)), 0, 12);
        }
    }
}
