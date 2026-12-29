--TEST--
swoole_thread: putenv() overwrites and unsets a variable without freeing the string still in environ
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_nts();
// Windows CRT copies the string and limits environment variables to 32,767 characters.
skip_if_win();
?>
--FILE--
<?php
require __DIR__ . '/../include/bootstrap.php';

// Above the maximum mmap threshold of glibc malloc, so a premature free() unmaps the string and crashes.
$size = 40 * 1024 * 1024;
foreach (['a', 'b', 'c'] as $char) {
    Assert::true(putenv('SW_PUTENV_LARGE=' . str_repeat($char, $size)));
    Assert::true(getenv('SW_PUTENV_LARGE') === str_repeat($char, $size));
}
Assert::true(putenv('SW_PUTENV_LARGE'));
Assert::false(getenv('SW_PUTENV_LARGE'));

// Short strings were overwritten in place.
for ($i = 0; $i < 100; $i++) {
    Assert::true(putenv("SW_PUTENV_SHORT=$i"));
    Assert::same(getenv('SW_PUTENV_SHORT'), (string) $i);
    Assert::true(putenv('SW_PUTENV_OTHER=' . str_repeat('x', $i)));
    if ($i % 3 === 0) {
        Assert::true(putenv('SW_PUTENV_SHORT'));
        Assert::false(getenv('SW_PUTENV_SHORT'));
    }
}

// The environment is still intact for a child process, and after the extension is unloaded at shutdown.
Assert::true(putenv('SW_PUTENV_SHORT=child'));
Assert::same(shell_exec('echo -n "$SW_PUTENV_SHORT"'), 'child');
echo "DONE\n";
?>
--EXPECT--
DONE
