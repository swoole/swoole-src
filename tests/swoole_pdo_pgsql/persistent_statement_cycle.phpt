--TEST--
swoole_pdo_pgsql: a persistent connection forgets a PHP 8.5 statement collected after its PDO object
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
skip_if_php_version_lower_than('8.5');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Coroutine;
use Swoole\Runtime;

class CachingPdo extends PDO
{
    public ?PDOStatement $stmt = null;

    public static function create(): self
    {
        $dsn = 'pgsql:host=' . PGSQL_HOST . ';port=' . PGSQL_PORT . ';dbname=' . PGSQL_DBNAME;
        return new self($dsn, PGSQL_USER, PGSQL_PASSWORD, [
            PDO::ATTR_PERSISTENT => true,
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        ]);
    }
}

function collect_cached_statement(int $prefetch): void
{
    $pdo = CachingPdo::create();
    $pdo->stmt = $pdo->prepare('VALUES (1), (2)', [PDO::ATTR_PREFETCH => $prefetch]);
    $pdo->stmt->execute();

    // With nothing else left to collect, the PDO object is found first and destroyed before its statement.
    gc_collect_cycles();
    unset($pdo);
    Assert::same(gc_collect_cycles(), 2);
}

function check_next_command(int $prefetch): void
{
    // Overwrite the freed 88-byte statement so that using it cannot go unnoticed.
    $filler = [];
    for ($i = 0; $i < 200; $i++) {
        $filler[] = str_repeat("\xff", 64);
    }

    $pdo = CachingPdo::create();
    if ($prefetch) {
        Assert::same($pdo->exec('SELECT 1'), 0);
    }
    $stmt = $pdo->prepare('SELECT 2', [PDO::ATTR_PREFETCH => $prefetch]);
    $stmt->execute();
    Assert::same((int) $stmt->fetchColumn(), 2);
    foreach ($filler as $string) {
        Assert::same($string, str_repeat("\xff", 64));
    }
}

function run_cached_statement_checks(): void
{
    foreach ([1, 0] as $prefetch) {
        foreach ([1, 0] as $nextPrefetch) {
            collect_cached_statement($prefetch);
            check_next_command($nextPrefetch);

            // A lazy query stays open if another PDO object shares the connection.
            $other = CachingPdo::create();
            collect_cached_statement($prefetch);
            check_next_command($nextPrefetch);
            unset($other);
        }
    }
}

run_cached_statement_checks();
Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
Coroutine\run('run_cached_statement_checks');

echo "DONE\n";
?>
--EXPECT--
DONE
