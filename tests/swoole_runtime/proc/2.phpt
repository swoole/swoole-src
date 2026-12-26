--TEST--
swoole_runtime/proc: proc_open
--SKIPIF--
<?php require __DIR__ . '/../../include/skipif.inc'; ?>
<?php
if (!is_executable('/bin/sleep')) exit('skip no sleep');
if (getenv('SKIP_SLOW_TESTS')) exit('skip slow test');
?>
--FILE--
<?php
require __DIR__ . '/../../include/bootstrap.php';

Swoole\Runtime::enableCoroutine();

go(function() {
    $ds = array(array('pipe', 'r'));

    $cat = proc_open(
        '/bin/sleep 2',
        $ds,
        $pipes
    );

    usleep(20000); // let the OS run the sleep process before sending the signal

    var_dump(proc_terminate($cat, 0)); // status check
    usleep(20000);
    $status = proc_get_status($cat);
    if (PHP_VERSION_ID >= 80300) {
        Assert::same(
            array_keys($status),
            ['command', 'pid', 'cached', 'running', 'signaled', 'stopped', 'exitcode', 'termsig', 'stopsig']
        );
        Assert::false($status['cached']);
        unset($status['cached']);
    }
    var_dump($status);

    var_dump(proc_terminate($cat)); // now really quit it
    usleep(20000);
    $status = proc_get_status($cat);
    if (PHP_VERSION_ID >= 80300) {
        Assert::false($status['cached']);
        unset($status['cached']);
    }
    var_dump($status);

    Assert::same(proc_close($cat), -1);

    echo "Done!\n";
});
Swoole\Event::wait();

?>
--EXPECTF--
bool(true)
array(8) {
  ["command"]=>
  string(12) "/bin/sleep 2"
  ["pid"]=>
  int(%d)
  ["running"]=>
  bool(true)
  ["signaled"]=>
  bool(false)
  ["stopped"]=>
  bool(false)
  ["exitcode"]=>
  int(-1)
  ["termsig"]=>
  int(0)
  ["stopsig"]=>
  int(0)
}
bool(true)
array(8) {
  ["command"]=>
  string(12) "/bin/sleep 2"
  ["pid"]=>
  int(%d)
  ["running"]=>
  bool(false)
  ["signaled"]=>
  bool(true)
  ["stopped"]=>
  bool(false)
  ["exitcode"]=>
  int(-1)
  ["termsig"]=>
  int(15)
  ["stopsig"]=>
  int(0)
}
Done!
