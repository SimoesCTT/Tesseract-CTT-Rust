#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cc=${CC:-gcc}
flags=$(pkg-config --cflags libcurl)
libs=$(pkg-config --libs libcurl)
"$cc" -Wall -Wextra -Werror -Iinclude $flags tests/ctt_model_parity.c src/ctt_convergence.c src/ctt_amplification.c -o /tmp/tesseract-ctt-c-model-check $libs -lm
/tmp/tesseract-ctt-c-model-check
printf 'Original C CTT model check: PASS\n'
