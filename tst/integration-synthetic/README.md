# Disposable synthetic ONVIF/RTSP integration test

This builds a **test-only, insecure binary** in a disposable container. Never deploy or export that binary. GNU linker wrappers replace claim state and root/shadow Basic authentication with a fixed mock; no claim, EULA acceptance, shadow modification, or real credential verification occurs. The wrappers also return loopback as the advertised ONVIF address (Docker's `none` network has no non-loopback interface) and raise thread stack sizes to at least 1 MiB for the container's glibc/FFmpeg. Consequently this does not validate production security, interface address selection, default stack sizes, discovery, launcher routing, or physical cameras.

The actual synthetic source, encoder, central HTTP/SOAP handlers and RTSP server run. The test checks HTTP rejection for missing/wrong mock credentials, obtains a profile and stream URI using the mock credential, and decodes changing RTSP frames from that URI. Distinct frame hashes demonstrate change, not visual correctness.

Prerequisites: x86-64 Docker Linux and a local image named `divinus-integration-test:local` containing a C compiler, make, git, pkg-config, FFmpeg development libraries, ffmpeg and Python 3. For example, the parent repository's `tests/integration/Dockerfile` builds that image when its builder base is available. No network access is needed to run the test. From the Divinus source directory:

```sh
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD:/source:ro" --entrypoint sh divinus-integration-test:local \
  /source/tst/integration-synthetic/run.sh
```

On PowerShell substitute an absolute Windows path for `$PWD`. Do not use host networking or publish ports. The script refuses a namespace with network interfaces other than loopback, but this is not a substitute for Docker isolation. All generated files and the mock-linked binary remain in the disposable container. The build explicitly adds `-lm` to the test link flags.
