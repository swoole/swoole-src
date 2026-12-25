--TEST--
swoole_pdo_odbc: NULL, long and multibyte values are fetched without reading past the column buffer
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

Co\run(static function (): void {
    $pdo = new PDO(ODBC_DSN);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->exec('DROP TABLE IF EXISTS odbc_long_column_values');
    $pdo->exec('CREATE TABLE odbc_long_column_values (id INT PRIMARY KEY, v VARCHAR(100), t LONGTEXT, n INT)'
        . ' CHARACTER SET utf8mb4');

    $rows = [
        1 => ['short', null, 1],
        2 => [null, 'small text', null],
        3 => ['x', str_repeat('a', 4000), 3],
        4 => ['y', str_repeat('b', 4064), 4],
        5 => ['z', str_repeat('c', 10000), 5],
        6 => ['w', str_repeat('d', 3 * 1024 * 1024), 6],
    ];
    $insert = $pdo->prepare('INSERT INTO odbc_long_column_values VALUES (?, ?, ?, ?)');
    foreach ($rows as $id => [$v, $t, $n]) {
        $insert->execute([$id, $v, $t, $n]);
    }

    // A column behind a long one is fetched with SQLGetData() as well, so both orders are checked.
    foreach (['id, v, t, n', 'id, t, v, n'] as $columns) {
        foreach ($rows as $id => [$v, $t, $n]) {
            $row = $pdo->query("SELECT {$columns} FROM odbc_long_column_values WHERE id = {$id}")
                ->fetch(PDO::FETCH_ASSOC);
            Assert::same($row['v'], $v, "v of row {$id} ({$columns})");
            Assert::true($row['t'] === $t, "t of row {$id} ({$columns})");
            Assert::same($row['n'] === null ? null : (int) $row['n'], $n, "n of row {$id} ({$columns})");
        }
    }

    // The driver may report the size of a multibyte column in characters: the value must never be
    // completed with bytes from behind the column buffer.
    $multibyte = str_repeat('é', 100);
    $insert->execute([7, $multibyte, 't', 7]);
    $value = $pdo->query('SELECT v FROM odbc_long_column_values WHERE id = 7')->fetchColumn();
    Assert::true(str_starts_with($multibyte, $value));

    $pdo->exec('DROP TABLE odbc_long_column_values');
});

echo "DONE\n";
?>
--EXPECT--
DONE
