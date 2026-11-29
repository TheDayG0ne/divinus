#!/bin/sh
set -eu
out=$(mktemp "${TMPDIR:-/tmp}/divinus-test-video.XXXXXX")
trap 'rm -f "$out"' EXIT HUP INT TERM
${CC:-cc} -DUVC_HAVE_FFMPEG -Isrc tst/test-video/test.c src/hal/uvc_hal.c src/hal/uvc_encoder.c $(pkg-config --cflags --libs libavcodec libavutil libswscale) -pthread -o "$out"
"$out"
