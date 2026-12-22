--TEST--
swoole_pdo_pgsql: standalone Pdo\Pgsql class registration, constants, and methods
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_php_version_lower_than('8.4');
skip_if_not_defined('SWOOLE_HOOK_PDO_PGSQL');
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/../include/api/pgsql_test_server.php';

Assert::true(class_exists(Pdo\Pgsql::class));
Assert::true(is_subclass_of(Pdo\Pgsql::class, PDO::class));

$reflection = new ReflectionClass(Pdo\Pgsql::class);
foreach (['lobCreate', 'lobOpen', 'lobUnlink'] as $method) {
    Assert::true($reflection->hasMethod($method), "Missing method Pdo\\Pgsql::{$method}");
}

$attrConst = $reflection->getReflectionConstant('ATTR_DISABLE_PREPARES');
Assert::true($attrConst !== false);
Assert::true(is_int($attrConst->getValue()));
if (PHP_VERSION_ID >= 80500) {
    Assert::false($attrConst->isDeprecated());
}

foreach ([
    'TRANSACTION_IDLE',
    'TRANSACTION_ACTIVE',
    'TRANSACTION_INTRANS',
    'TRANSACTION_INERROR',
    'TRANSACTION_UNKNOWN',
] as $constantName) {
    $const = $reflection->getReflectionConstant($constantName);
    Assert::true($const !== false, "Missing constant Pdo\\Pgsql::{$constantName}");
    Assert::true(is_int($const->getValue()));
    if (PHP_VERSION_ID >= 80500) {
        Assert::true($const->isDeprecated(), "Expected Pdo\\Pgsql::{$constantName} to be deprecated on PHP 8.5+");
    }
}

class UninitializedPgsql extends Pdo\Pgsql
{
    public function __construct()
    {
    }
}

$uninitialized = new UninitializedPgsql();
Assert::throws(static fn() => $uninitialized->escapeIdentifier('test'), Error::class);
Assert::throws(
    static fn() => $uninitialized->setNoticeCallback(static function (string $message): void {
    }),
    Error::class
);

$pm = new ProcessManager;
$pm->parentFunc = function () use ($pm) {
    Swoole\Runtime::enableCoroutine(SWOOLE_HOOK_PDO_PGSQL);
    Co\run(function () use ($pm) {
        $dsn = pgsql_test_dsn($pm->getFreePort());
        $options = [
            Pdo\Pgsql::ATTR_DISABLE_PREPARES => true,
            PDO::ATTR_EMULATE_PREPARES => true,
        ];

        foreach (['connect', 'new'] as $mode) {
            $pdo = $mode === 'connect'
                ? PDO::connect($dsn, 'user', 'pass', $options)
                : new Pdo\Pgsql($dsn, 'user', 'pass', $options);

            Assert::true($pdo instanceof Pdo\Pgsql);
            Assert::true($pdo->getAttribute(Pdo\Pgsql::ATTR_DISABLE_PREPARES));
            Assert::same($pdo->getPid(), 1234);
            Assert::same($pdo->escapeIdentifier('my"table'), '"my""table"');

            $notices = [];
            $pdo->setNoticeCallback(static function (string $message) use (&$notices): void {
                $notices[] = trim($message);
            });
            Assert::eq($pdo->query('SELECT 1')->fetchColumn(), 1);
            Assert::same(count($notices), 1);
            Assert::contains($notices[0], 'hello notice');

            $notify = $pdo->getNotify(PDO::FETCH_ASSOC, 0);
            Assert::same($notify, [
                'message' => 'chan_one',
                'pid' => 4321,
                'payload' => 'payload_one',
            ]);
            Assert::false($pdo->getNotify(PDO::FETCH_ASSOC, 0));

            $pdo->setNoticeCallback(null);
            Assert::eq($pdo->query('SELECT 1')->fetchColumn(), 1);
            Assert::same(count($notices), 1);
        }
    });
    $pm->kill();
    echo "DONE\n";
};
$pm->childFunc = function () use ($pm) {
    $server = stream_socket_server('tcp://127.0.0.1:' . $pm->getFreePort());
    $pm->wakeup();
    $ready = pgsql_test_packet('Z', 'I');
    $notice1 = pgsql_test_packet('N', "SNOTICE\0C00000\0Mhello notice\0\0");
    $notice2 = pgsql_test_packet('N', "SNOTICE\0C00000\0Mignored notice\0\0");
    $notify = pgsql_test_packet('A', pack('N', 4321) . "chan_one\0payload_one\0");

    for ($i = 0; $i < 2; $i++) {
        $client = pgsql_test_accept($server);

        Assert::same(pgsql_test_read_message($client)[0], 'Q');
        fwrite($client, $notice1 . $notify . pgsql_test_result() . $ready);

        Assert::same(pgsql_test_read_message($client)[0], 'Q');
        fwrite($client, $notice2 . pgsql_test_result() . $ready);
    }
};
$pm->childFirst();
$pm->run();
?>
--EXPECT--
DONE
