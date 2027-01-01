#!/bin/sh
# Para abrir NetSpectre en Mac o Linux: sh abrir.sh
cd "$(dirname "$0")" || exit 1
exec python3 netspectre.py "$@"
