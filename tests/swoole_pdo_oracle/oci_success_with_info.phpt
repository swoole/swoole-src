--TEST--
swoole_pdo_oracle: Handling OCI_SUCCESS_WITH_INFO
--SKIPIF--
<?php
require __DIR__ . '/../include/skipif.inc';
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_oracle.inc';
PdoOracleTest::skip();
?>
--FILE--
<?php
use function Swoole\Coroutine\run;
require __DIR__ . '/../include/bootstrap.php';
require __DIR__ . '/pdo_oracle.inc';

function connectAsAdmin(): PDO {
    return PdoOracleTest::create();
}

function connectAsUser(string $username, string $password): PDO {
    return new PDO(ORACLE_TNS, $username, $password);
}

function dropProfile(PDO $conn): void {
    $conn->exec(<<<'SQL'
BEGIN
    EXECUTE IMMEDIATE 'DROP PROFILE BUG77120_PROFILE CASCADE';
EXCEPTION
    WHEN OTHERS THEN
        IF SQLCODE != -2380 THEN
            RAISE;
        END IF;
END;
SQL
    );
}

function dropUser(PDO $conn): void {
    $conn->exec(<<<'SQL'
BEGIN
    EXECUTE IMMEDIATE 'DROP USER BUG77120_USER CASCADE';
EXCEPTION
    WHEN OTHERS THEN
        IF SQLCODE != -1918 THEN
            RAISE;
        END IF;
END;
SQL
    );
}

function triggerCompilationError(PDO $conn): void {
    $conn->exec(<<<'SQL'
CREATE OR REPLACE FUNCTION BUG77120(INT A) RETURN INT
AS
BEGIN
    RETURN 0;
END;
SQL
    );
}

Co::set(['hook_flags'=> SWOOLE_HOOK_PDO_ORACLE]);
run(function() {
    $conn = connectAsAdmin();

    dropUser($conn);
    dropProfile($conn);

    $password = bin2hex(random_bytes(8));

    $conn->exec('CREATE PROFILE BUG77120_PROFILE LIMIT PASSWORD_LIFE_TIME 1/86400 PASSWORD_GRACE_TIME 1');
    $conn->exec('CREATE USER BUG77120_USER IDENTIFIED BY "' . $password . '" PROFILE BUG77120_PROFILE');
    $conn->exec('GRANT CREATE SESSION TO BUG77120_USER');

    // let the password expire
    sleep(3); // 2 seconds is causing random test failures

    $conn = connectAsUser('BUG77120_USER', $password);
    $error = $conn->errorInfo();
    Assert::same($error[0], 'HY000');
    // Oracle versions report either the grace-period warning or the profile's password-expiry warning.
    Assert::true(in_array($error[1], [28002, 28098], true));
    Assert::contains($error[2], 'OCISessionBegin: OCI_SUCCESS_WITH_INFO: ORA-' . $error[1] . ':');
    echo "PASSWORD EXPIRY WARNING\n";

    $conn = connectAsAdmin();
    dropUser($conn);
    dropProfile($conn);

    $conn->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_WARNING);
    triggerCompilationError($conn);
    var_dump($conn->errorInfo());

    $conn->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    triggerCompilationError($conn);
    var_dump($conn->errorInfo());
});

?>
--EXPECTF--
PASSWORD EXPIRY WARNING
array(3) {
  [0]=>
  string(5) "HY000"
  [1]=>
  int(24344)
  [2]=>
  string(%d) "OCIStmtExecute: OCI_SUCCESS_WITH_INFO: ORA-24344: %s
 (%s:%d)"
}
array(3) {
  [0]=>
  string(5) "HY000"
  [1]=>
  int(24344)
  [2]=>
  string(%d) "OCIStmtExecute: OCI_SUCCESS_WITH_INFO: ORA-24344: %s
 (%s:%d)"
}
