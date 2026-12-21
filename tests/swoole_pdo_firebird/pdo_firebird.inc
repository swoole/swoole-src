<?php
declare(strict_types=1);

class PdoFirebirdTest
{
    public static function skip() {
        skip_if_win();
        skip_if_extension_not_exist('pdo_firebird');
        try {
            $db = self::create();
        } catch (PDOException $e) {
            die("skip " . $e->getMessage());
        }
    }

    public static function create(): PDO
    {
        return new PDO(FIREBIRD_DSN, FIREBIRD_USER, FIREBIRD_PASSWORD);
    }
}
