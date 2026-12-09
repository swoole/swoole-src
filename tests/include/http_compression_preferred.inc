<?php

function compression_preferred_body(): string
{
    return str_repeat('compression preference ', 64);
}

function compression_preferred_cases(string $preferred): array
{
    $other = $preferred === 'gzip' ? 'deflate' : 'gzip';
    $cases = [
        [null, null],
        ['', null],
        ['unknown', null],
        [$other, $other],
        [$preferred, $preferred],
        [strtoupper($preferred), $preferred],
        ["$preferred;q=0", null],
        ["$preferred;q=invalid", null],
        ['*;q=0', null],
        ["$preferred;q=0, *;q=0", null],
        ["$preferred;q=0, $other", $other],
        ["$preferred;q=0, $other, br;q=0, zstd;q=0, *;q=1", $other],
        ["$preferred;q=0.5, $other;q=0.9", $other],
        ["$preferred;q=0.9, $other;q=0.5", $preferred],
        ["$preferred;q=0.5, $other;q=0.5", $preferred],
        ["$other;q=0.5, $preferred;q=0.5", $preferred],
        ['*;q=0.5', $preferred],
        ["$preferred;q=0.1, *;q=0.5", defined('SWOOLE_HAVE_BROTLI') ? 'br' : $other],
        ["$preferred;q=0.5, identity;q=1", null],
        ["$preferred;q=0.5, identity;q=0.5", null],
        ["$preferred;q=0.5, identity;q=0.1", $preferred],
    ];
    foreach (['SWOOLE_HAVE_BROTLI' => 'br', 'SWOOLE_HAVE_ZSTD' => 'zstd'] as $feature => $coding) {
        if (defined($feature)) {
            $cases[] = ["$coding, $preferred", $preferred];
            $cases[] = ["$preferred;q=0.5, $coding;q=0.9", $coding];
            $cases[] = ["$coding;q=0.5, $preferred;q=0.9", $preferred];
        }
    }
    return $cases;
}
