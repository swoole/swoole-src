<?php
require __DIR__ . '/../include/skipif.inc';
skip_if_win();
skip_if_extension_not_exist('pdo_odbc');
require __DIR__ . '/../include/config.php';

try {
    new PDO(ODBC_DSN);
} catch (PDOException $e) {
    skip($e->getMessage());
}
