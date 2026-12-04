#!/usr/bin/env bash
# Runs inside the image of uitest/Dockerfile (see scripts/jetbrains-ui-test.sh):
# creates the fixture project, starts the IDE with the plugin and the
# Remote-Robot server under Xvfb, runs the uiTest task against it and stops it.
set -euo pipefail
cd /work
REPORTS=build/reports/ui-test
rm -rf "$REPORTS"; mkdir -p "$REPORTS"

# Fixture project: a git checkout whose origin is the stub API's repository.
PROJECT=/tmp/governedcode-ui-project
rm -rf "$PROJECT"; mkdir -p "$PROJECT/src" "$PROJECT/config"
cat > "$PROJECT/src/app.py" <<'PY'
import hashlib


def find_user(db, name):
    return db.execute("SELECT * FROM users WHERE name = '" + name + "'")


def fingerprint(data):
    return hashlib.md5(data).hexdigest()
PY
printf '<settings>\n  <debug>true</debug>\n</settings>\n' > "$PROJECT/config/settings.xml"
git -C "$PROJECT" init -q -b main
git -C "$PROJECT" remote add origin git@github.com:example-org/demo-app.git
git -C "$PROJECT" -c user.name=uitest -c user.email=uitest@example.invalid add -A
git -C "$PROJECT" -c user.name=uitest -c user.email=uitest@example.invalid commit -q -m fixture

# Fresh IDE configuration on every run (the IDE and plugins stay cached), so the
# test starts unconfigured.
rm -rf .intellijPlatform/sandbox/*/*/config_runIdeForUiTests .intellijPlatform/sandbox/*/*/system_runIdeForUiTests \
  .intellijPlatform/sandbox/*/*/log_runIdeForUiTests

echo "== starting the IDE (runIdeForUiTests) under Xvfb"
setsid xvfb-run -a -s "-screen 0 1600x1000x24" \
  ./gradlew --no-daemon runIdeForUiTests -PuiTestProject="$PROJECT" > "$REPORTS/ide-gradle.log" 2>&1 &
IDE_PID=$!
stop_ide() {
  kill -TERM -- "-$IDE_PID" 2>/dev/null || true
  sleep 5
  kill -KILL -- "-$IDE_PID" 2>/dev/null || true
  find .intellijPlatform -path '*log_runIdeForUiTests*' -name 'idea.log' -exec cp {} "$REPORTS/idea.log" \; 2>/dev/null || true
}
trap stop_ide EXIT

# The first run downloads the IDE (about 1.5 GB) before starting it.
for _ in $(seq 1 "${UI_TEST_START_TIMEOUT:-1800}"); do
  if curl -s -o /dev/null http://127.0.0.1:8082/hello; then break; fi
  if ! kill -0 "$IDE_PID" 2>/dev/null; then echo "the IDE exited early:"; tail -50 "$REPORTS/ide-gradle.log"; exit 1; fi
  sleep 1
done
curl -s -o /dev/null http://127.0.0.1:8082/hello || { echo "Remote-Robot server did not start"; tail -50 "$REPORTS/ide-gradle.log"; exit 1; }
echo "== Remote-Robot server is up; running uiTest"
./gradlew --no-daemon uiTest "$@"
