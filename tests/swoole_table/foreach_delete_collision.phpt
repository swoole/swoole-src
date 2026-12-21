--TEST--
swoole_table: deleting rows during iteration must not carry the collision offset into the next bucket
--SKIPIF--
<?php require __DIR__ . '/../include/skipif.inc'; ?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

use Swoole\Table;

foreach ([['b@'], ['aa', 'b@'], ['aa']] as $deletions) {
    $table = new Table(64);
    $table->column('id', Table::TYPE_INT);
    $table->create();

    // With 64 buckets, the low six bits of the Zend hash group aa/b@ and ab/bA.
    foreach (['aa', 'b@', 'ab', 'bA'] as $id => $key) {
        Assert::true($table->set($key, ['id' => $id]));
    }
    Assert::same($table->stats()['conflict_count'], 2);

    $seen = [];
    foreach ($table as $key => $row) {
        $seen[] = $key;
        if (count($seen) === 1) {
            foreach ($deletions as $delete) {
                Assert::true($table->del($delete));
            }
        }
    }
    echo implode(',', $seen), "\n";
    $table->destroy();
}
?>
--EXPECT--
aa,ab,bA
aa,ab,bA
aa,b@,ab,bA
