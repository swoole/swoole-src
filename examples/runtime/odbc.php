<?php
// Install pdo_odbc and configure the mysql-test DSN for the RemoteObject worker.
function test()
{
    try {
        $dbh = new PDO("odbc:mysql-test");
        $res = $dbh->query("select sleep(1) s");
        var_dump($res->fetchAll());
        $dbh = null;
    } catch (PDOException $exception) {
        echo $exception->getMessage();
        exit;
    }
}

Co::set(['hook_flags' => SWOOLE_HOOK_PDO_ODBC]);

Co\run(function () {
    test();
});
