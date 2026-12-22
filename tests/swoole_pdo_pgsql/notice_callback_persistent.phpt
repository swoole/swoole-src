--TEST--
swoole_pdo_pgsql: a notice callback does not outlive its persistent connection object
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
skip_if_class_not_exist('Pdo\Pgsql');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

function run_job(int $n, bool $setCallback): void
{
    $dsn = 'pgsql:host=' . PGSQL_HOST . ';port=' . PGSQL_PORT . ';dbname=' . PGSQL_DBNAME;
    $db = new Pdo\Pgsql($dsn, PGSQL_USER, PGSQL_PASSWORD, [PDO::ATTR_PERSISTENT => true]);
    if ($setCallback) {
        $db->setNoticeCallback(function ($message) {
            echo trim($message), "\n";
        });
    }
    $db->exec("DO $$ BEGIN RAISE NOTICE 'job {$n}'; END $$");
    echo "job {$n} done\n";
}

run_job(1, true);
run_job(2, false);
run_job(3, true);
?>
--EXPECT--
NOTICE:  job 1
job 1 done
job 2 done
NOTICE:  job 3
job 3 done
