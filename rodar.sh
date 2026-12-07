#!/bin/bash

make || exit 1

if [[ "$#" -ne 2 && "$#" -ne 3 ]]; then
    echo "Numero de parametros errado."
    echo "Utilização do programa: $0 {ip do servidor} {caminho do arquivo} {porta(opcional)}"
    exit 2
fi

IP="$1"
if [[ "$IP" == "localhost" ]]; then
    IP="127.0.0.1"
fi
ARQUIVO="$2"
PORTA=()
if [[ "$#" -eq 3 ]]; then
    PORTA=("$3")
fi

SRV_PID=""
cleanup() {
    if [[ -n "$SRV_PID" ]] && kill -0 "$SRV_PID" 2>/dev/null; then
        kill "$SRV_PID" 2>/dev/null
        wait "$SRV_PID" 2>/dev/null
    fi
}
trap cleanup EXIT INT TERM

./programaServidor "$IP" "${PORTA[@]}" &
SRV_PID=$!

sleep 0.5
if ! kill -0 "$SRV_PID" 2>/dev/null; then
    wait "$SRV_PID"
    exit $?
fi

./programaCliente "$IP" "$ARQUIVO" "${PORTA[@]}"
CLI_STATUS=$?

if [[ "$CLI_STATUS" -ne 0 ]]; then
    exit "$CLI_STATUS"
fi

wait "$SRV_PID"
SRV_STATUS=$?
SRV_PID=""
exit "$SRV_STATUS"
