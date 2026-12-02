<?php
/**
 * config.php  -  C6 Data Protection (no secrets in source code)
 *
 * Reads settings and secrets (database password, encryption key) from an
 * environment file that is NOT part of the source code / repository.
 *
 * Search order (first one found wins):
 *   1. the file named in the CLINIC_ENV_FILE environment variable
 *   2. ../clinic_inventory.env   (one level ABOVE the web root - recommended)
 *   3. ./.env                    (inside the app folder; blocked by .htaccess)
 *
 * A real environment variable always overrides the file.
 */

function cfg(string $key, $default = null)
{
    static $values = null;

    if ($values === null) {
        $values = [];
        $candidates = [];

        $custom = getenv('CLINIC_ENV_FILE');
        if ($custom) {
            $candidates[] = $custom;
        }
        $candidates[] = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'clinic_inventory.env';
        $candidates[] = __DIR__ . DIRECTORY_SEPARATOR . '.env';

        foreach ($candidates as $file) {
            if (!is_readable($file) || !is_file($file)) {
                continue;
            }
            foreach (file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
                $line = trim($line);
                if ($line === '' || $line[0] === '#' || strpos($line, '=') === false) {
                    continue;
                }
                [$k, $v] = explode('=', $line, 2);
                $values[trim($k)] = trim(trim($v), "\"'");
            }
            break;
        }
    }

    $fromEnv = getenv($key);
    if ($fromEnv !== false && $fromEnv !== '') {
        return $fromEnv;
    }

    return array_key_exists($key, $values) && $values[$key] !== '' ? $values[$key] : $default;
}

function cfg_bool(string $key, bool $default = false): bool
{
    $v = cfg($key);
    if ($v === null) {
        return $default;
    }
    return in_array(strtolower((string) $v), ['1', 'true', 'yes', 'on'], true);
}

function cfg_int(string $key, int $default): int
{
    $v = cfg($key);
    return ($v !== null && preg_match('/^\d+$/', (string) $v)) ? (int) $v : $default;
}
