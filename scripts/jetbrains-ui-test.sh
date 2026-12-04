#!/usr/bin/env bash
# Opt-in UI test of the JetBrains plugin in a real IDE: IntelliJ IDEA (the
# platformVersion of ide/jetbrains/gradle.properties) with the plugin and the
# Remote-Robot server, under a virtual display (Xvfb) in a container. The test
# (ide/jetbrains/src/uiTest) configures the server URL and token in the
# settings, loads findings from a stub Governed Code API inside the container and
# checks the tool window and the editor annotations.
# Only Docker is needed on the host. Gradle and the IDE are cached in
# GOVERNED_CODE_GRADLE_CACHE (as for scripts/gradle-jetbrains.sh).
# Reports and screenshots: ide/jetbrains/build/reports/ui-test/ and
# ide/jetbrains/build/reports/tests/uiTest/.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${UI_TEST_IMAGE:-governedcode-jetbrains-uitest:local}"
CACHE="${GOVERNED_CODE_GRADLE_CACHE:-$HOME/.cache/governedcode-gradle}"
case "$CACHE" in /*) mkdir -p "$CACHE" ;; esac
docker build -q -t "$IMAGE" "$ROOT/ide/jetbrains/uitest" >/dev/null
exec docker run --rm --init -u "$(id -u):$(id -g)" -e HOME=/tmp -e GRADLE_USER_HOME=/gradle \
  -e UI_TEST_START_TIMEOUT --shm-size=1g \
  -v "$CACHE":/gradle -v "$ROOT/ide/jetbrains":/work -w /work "$IMAGE" uitest/run-in-container.sh "$@"
