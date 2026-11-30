#!/bin/sh
# Intended only as the entrypoint of a disposable --network none container.
set -eu
[ "$(uname -m)" = x86_64 ] || { echo 'requires x86_64 Linux' >&2; exit 1; }
[ "$(ls /sys/class/net | wc -l)" -eq 1 ] && [ -e /sys/class/net/lo ] || { echo 'refusing non-isolated network namespace' >&2; exit 1; }
cp -a /source /tmp/divinus-test-source
cd /tmp/divinus-test-source
rm -f .git
git init -q
make -C src clean GIT_REV=test >/dev/null
cc -c tst/integration-synthetic/mock-security.c -o /tmp/mock-security.o
libs="$(pkg-config --libs libavcodec libavutil libswscale) -lm /tmp/mock-security.o -Wl,--wrap=claim_state -Wl,--wrap=shadow_auth_basic -Wl,--wrap=network_address -Wl,--wrap=pthread_attr_setstacksize"
make -C src -j4 GIT_REV=test UVC_FFMPEG=1 OPT='-O2 -pthread' FFMPEG_LIBS="$libs"
python3 - <<'PY'
from pathlib import Path
p = Path('divinus.yaml')
s = p.read_text()
s = s.replace('web_port: 80', 'web_port: 18080').replace('watchdog: 30', 'watchdog: 0')
s = s.replace('osd:\n  enable: true', 'osd:\n  enable: false')
s = s.replace('onvif:\n  enable: false', 'onvif:\n  enable: true')
s = s.replace('  port: 554', '  port: 18554')
s = s.replace('  width: 3840', '  width: 640').replace('  height: 2160', '  height: 480').replace('  fps: 20', '  fps: 30')
s = s.replace('mjpeg:\n  enable: true', 'mjpeg:\n  enable: false')
p.write_text(s)
PY
python3 tst/integration-synthetic/test.py
