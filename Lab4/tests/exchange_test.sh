#!/usr/bin/env bash
set -euo pipefail

receiver=$1
sender=$2
algorithm=$3
message=$4
sender_algorithm=${5:-$algorithm}
test_dir=$(mktemp -d /tmp/lab4-exchange-XXXXXX)
receiver_pid=

# При ошибке останавливает только запущенный этим тестом процесс и показывает журнал.
cleanup() {
    status=$?
    trap - EXIT
    if [[ -n "$receiver_pid" ]]; then
        kill "$receiver_pid" 2>/dev/null || true
        wait "$receiver_pid" 2>/dev/null || true
    fi
    if (( status != 0 )); then
        cat "$test_dir/receiver.log"
        if [[ -f "$test_dir/sender.log" ]]; then
            cat "$test_dir/sender.log"
        fi
        echo "Logs: $test_dir"
    fi
    exit "$status"
}
trap cleanup EXIT

"$receiver" "$algorithm" > "$test_dir/receiver.log" 2>&1 &
receiver_pid=$!

# Ждёт готовности слушающего сокета без пробного подключения к нему.
ready=0
for (( attempt = 0; attempt < 100; ++attempt )); do
    if grep -q '^Waiting on ' "$test_dir/receiver.log"; then
        ready=1
        break
    fi
    if ! kill -0 "$receiver_pid" 2>/dev/null; then
        exit 1
    fi
    sleep 0.05
done
(( ready == 1 ))

if [[ "$sender_algorithm" != "$algorithm" ]]; then
    if "$sender" "$sender_algorithm" "$message" > "$test_dir/sender.log" 2>&1; then
        exit 1
    fi
    if wait "$receiver_pid"; then
        receiver_pid=
        exit 1
    fi
    receiver_pid=
    grep -q 'must use the same cipher' "$test_dir/receiver.log"
    exit 0
fi

"$sender" "$algorithm" "$message" > "$test_dir/sender.log" 2>&1
wait "$receiver_pid"
receiver_pid=
grep -Fqx "Decrypted: $message" "$test_dir/receiver.log"
grep -q '^OK: DH key agreed;' "$test_dir/sender.log"
