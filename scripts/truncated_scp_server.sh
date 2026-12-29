#!/bin/sh

printf 'startup warning\n' >&2

# Exchange the timestamp and file headers before sending a download.
start_download() {
    dd bs=1 count=1 of=/dev/null 2>/dev/null
    printf 'T0 0 0 0\n'
    dd bs=1 count=1 of=/dev/null 2>/dev/null
    printf 'C0644 %s %s\n' "${2:-10}" "$1"
    dd bs=1 count=1 of=/dev/null 2>/dev/null
}

start_upload() {
    printf '\0'
    IFS= read -r _ || exit 1
    printf '\0'
    IFS= read -r _ || exit 1
    printf '\0'
}

read_small_upload() {
    start_upload
    dd bs=1 count=10 of=/dev/null 2>/dev/null
    if [ "$(dd bs=1 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')" != "00" ]; then
        printf '\001missing trailing status byte\n'
        exit 1
    fi
}

case "${SSH_ORIGINAL_COMMAND:-}" in
    'scp -pf '*changed*)
        start_download changed.txt
        printf '0123456789'
        printf '\001scp: /changed.txt: Broken pipe\r\n'
        ;;
    'scp -pf '*negative-size*)
        start_download negative-size.txt -1
        head -c 16384 /dev/zero | tr '\0' 'A'
        ;;
    'scp -pf '*missing-status*)
        start_download missing-status.txt
        printf '0123456789'
        ;;
    'scp -pf '*)
        start_download truncated.txt
        printf 'read warning\n' >&2
        printf 'abc'
        ;;
    'scp -pt '*full*)
        read_small_upload
        printf '\001scp: /full.bin: No space left on device\n'
        ;;
    'scp -pt '*missing-status*)
        read_small_upload
        ;;
    'scp -pt '*status-stall*)
        read_small_upload
        sleep 5
        ;;
    'scp -pt '*stall*)
        start_upload
        dd bs=1 count=1 of=/dev/null 2>/dev/null
        sleep 3
        ;;
    'scp -pt '*)
        start_upload
        dd bs=1 count=1 of=/dev/null 2>/dev/null
        printf 'write warning\n' >&2
        printf '\001scp: /upload.bin: No space left on device\n'
        sleep 1
        exit 1
        ;;
    *)
        exit 1
        ;;
esac
