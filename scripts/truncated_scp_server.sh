#!/bin/sh

printf 'startup warning\n' >&2

case "${SSH_ORIGINAL_COMMAND:-}" in
    'scp -pf '*changed*)
        dd bs=1 count=1 of=/dev/null 2>/dev/null
        printf 'T0 0 0 0\n'
        dd bs=1 count=1 of=/dev/null 2>/dev/null
        printf 'C0644 10 changed.txt\n'
        dd bs=1 count=1 of=/dev/null 2>/dev/null
        printf '0123456789'
        printf '\001scp: /changed.txt: Broken pipe\n'
        ;;
    'scp -pf '*)
        dd bs=1 count=1 of=/dev/null 2>/dev/null
        printf 'T0 0 0 0\n'
        dd bs=1 count=1 of=/dev/null 2>/dev/null
        printf 'C0644 10 truncated.txt\n'
        dd bs=1 count=1 of=/dev/null 2>/dev/null
        printf 'read warning\n' >&2
        printf 'abc'
        ;;
    'scp -pt '*full*)
        printf '\0'
        IFS= read -r _
        printf '\0'
        IFS= read -r _
        printf '\0'
        dd bs=1 count=10 of=/dev/null 2>/dev/null
        if [ "$(dd bs=1 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')" = "00" ]; then
            printf '\001scp: /full.bin: No space left on device\n'
        else
            printf '\001missing trailing status byte\n'
        fi
        ;;
    'scp -pt '*status-stall*)
        printf '\0'
        IFS= read -r _
        printf '\0'
        IFS= read -r _
        printf '\0'
        dd bs=1 count=10 of=/dev/null 2>/dev/null
        if [ "$(dd bs=1 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')" = "00" ]; then
            sleep 5
        else
            printf '\001missing trailing status byte\n'
        fi
        ;;
    'scp -pt '*stall*)
        printf '\0'
        IFS= read -r _
        printf '\0'
        IFS= read -r _
        printf '\0'
        dd bs=1024 count=10 of=/dev/null 2>/dev/null
        sleep 3
        ;;
    'scp -pt '*)
        printf '\0'
        IFS= read -r _
        printf '\0'
        IFS= read -r _
        printf '\0'
        dd bs=1024 count=10 of=/dev/null 2>/dev/null
        printf 'write warning\n' >&2
        printf '\001scp: /upload.bin: No space left on device\n'
        sleep 1
        exit 1
        ;;
    *)
        exit 1
        ;;
esac
