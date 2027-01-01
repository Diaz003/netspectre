#!/bin/sh
# Para abrir NetSpectre desde el movil, por Tailscale, en Mac o Linux: sh abrir-fuera.sh
cd "$(dirname "$0")" || exit 1
exec python3 netspectre.py --fuera "$@"
