"""Real ash/flock concurrency with disposable fake services; no router actions."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "root/etc/init.d/passwall2"


class ServiceQueueTests(unittest.TestCase):
    def setUp(self):
        self.busybox = shutil.which("busybox")
        if not self.busybox or not shutil.which("flock"):
            self.fail("Linux busybox and flock are required for service queue checks")
        self.temp = tempfile.TemporaryDirectory(prefix="boltwrt-service-queue-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.children = []
        self.addCleanup(self.stop_children)
        (self.root / "usr/share/passwall2").mkdir(parents=True)
        (self.root / "bin").mkdir()
        self.write("usr/share/passwall2/utils.sh", '''CONFIG=passwall2
APP_PATH="$TASK_ROOT/usr/share/passwall2"
LOCK_PATH="$TASK_ROOT/locks"
log_i18n() { printf '%s\\n' "$*" >> "$TASK_ROOT/messages"; }
''')
        self.write("usr/share/passwall2/app.sh", '''#!/bin/sh
set -eu
mkdir "$TASK_ROOT/active" || exit 91
trap 'rmdir "$TASK_ROOT/active"' EXIT
version=$(cat "$TASK_ROOT/config")
printf '%s %s\\n' "$1" "$version" >> "$TASK_ROOT/calls"
[ ! -e "$TASK_ROOT/fail-$1" ] || exit 7
while [ "$1" = stop ] && [ -e "$TASK_ROOT/hold-stop" ]; do sleep 0.05; done
if [ "$1" = start ]; then
    touch "$TASK_ROOT/starting"
    while [ -e "$TASK_ROOT/hold" ]; do sleep 0.05; done
    printf '%s\\n' "$version" > "$TASK_ROOT/running"
fi
''', executable=True)
        self.write("bin/lua", '''#!/bin/sh
touch "$TASK_ROOT/update-probed"
[ ! -e "$TASK_ROOT/update-held" ]
''', executable=True)
        self.write("config", "first\n")
        self.env = dict(os.environ, IPKG_INSTROOT=str(self.root), TASK_ROOT=str(self.root),
                        PATH=str(self.root / "bin") + ":" + os.environ["PATH"])

    def write(self, name, content, executable=False):
        path = self.root / name
        path.write_text(content)
        if executable:
            path.chmod(0o755)

    def stop_children(self):
        (self.root / "hold").unlink(missing_ok=True)
        (self.root / "update-held").unlink(missing_ok=True)
        (self.root / "hold-stop").unlink(missing_ok=True)
        for process in self.children:
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()

    def launch(self, action, *arguments):
        code = '. "$1"; shift; config_revision() { sha256sum "$TASK_ROOT/config" | cut -d " " -f1; }; "$@"'
        process = subprocess.Popen([self.busybox, "ash", "-c", code, "fixture", str(SOURCE), action, *arguments],
                                   env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.children.append(process)
        return process

    def wait_for(self, condition):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if condition():
                return
            time.sleep(0.02)
        self.fail("fixture condition did not arrive")

    def finish(self, process, expected=0):
        out, err = process.communicate(timeout=8)
        self.assertEqual(process.returncode, expected, out + err)
        return out

    def test_concurrent_reloads_coalesce_and_apply_latest_config(self):
        self.write("hold", "")
        first = self.launch("restart")
        self.wait_for(lambda: (self.root / "starting").exists())
        self.write("config", "latest\n")
        requests = [self.launch("reload") for _ in range(6)]
        request = self.root / "locks/passwall2.request"
        self.wait_for(lambda: request.read_text().splitlines()[0] == "7")
        (self.root / "hold").unlink()
        for process in [first, *requests]:
            self.finish(process)
        calls = (self.root / "calls").read_text().splitlines()
        self.assertEqual(calls, ["stop first", "start first", "stop latest", "start latest"])
        self.assertEqual((self.root / "running").read_text(), "latest\n")
        self.assertIn("requested=7 completed=7 result=0", self.finish(self.launch("status")))

    def test_stop_supersedes_subscription_wait(self):
        self.write("update-held", "")
        restart = self.launch("restart")
        self.wait_for(lambda: (self.root / "update-probed").exists())
        stop = self.launch("stop")
        self.finish(stop)
        self.finish(restart)
        self.assertEqual((self.root / "calls").read_text().splitlines(), ["stop first"])
        self.assertFalse((self.root / "running").exists())

    def test_stop_failure_is_reported_and_does_not_start(self):
        self.write("fail-stop", "")
        self.finish(self.launch("restart"), expected=7)
        self.assertEqual((self.root / "calls").read_text().splitlines(), ["stop first"])
        self.finish(self.launch("status"), expected=1)
        (self.root / "fail-stop").unlink()
        self.finish(self.launch("restart"))
        self.assertIn("completed=2 result=0", self.finish(self.launch("status")))

    def test_start_failure_is_reported_and_a_new_request_can_retry(self):
        self.write("fail-start", "")
        self.finish(self.launch("start"), expected=7)
        self.finish(self.launch("status"), expected=1)
        (self.root / "fail-start").unlink()
        self.finish(self.launch("start"))
        self.assertEqual((self.root / "running").read_text(), "first\n")

    def test_automatic_restart_cannot_override_a_user_stop(self):
        self.write("hold-stop", "")
        stop = self.launch("stop")
        self.wait_for(lambda: (self.root / "calls").exists())
        for reason in ("boot", "monitor", "cron", "iface"):
            self.finish(self.launch("restart", reason))
        (self.root / "hold-stop").unlink()
        self.finish(stop)
        self.assertEqual((self.root / "calls").read_text().splitlines(), ["stop first"])
        self.assertIn("requested=1 completed=1", self.finish(self.launch("status")))
        self.finish(self.launch("restart"))
        self.assertEqual((self.root / "running").read_text(), "first\n")

    def test_status_is_dispatched_by_real_rc_common(self):
        base = Path(os.environ.get("BOLTWRT_BASE_FILES", "/missing-base-files"))
        self.assertTrue((base / "etc/rc.common").is_file(), "set BOLTWRT_BASE_FILES to the firmware package/base-files/files")
        for name in ("lib/functions.sh", "lib/functions/service.sh"):
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(base / name, target)
        self.finish(self.launch("start"))
        result = subprocess.run([self.busybox, "ash", str(base / "etc/rc.common"), str(SOURCE), "status"],
                                env=self.env, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("requested=1 completed=1 result=0", result.stdout)

    def app_start(self, preamble):
        source = SOURCE.parents[2] / "usr/share/passwall2/app.sh"
        text = source.read_text()
        offset = text.index("\nstart() {\n") + 1
        body = text[offset:text.index("\n}\n", offset) + 3]
        return subprocess.run([self.busybox, "ash", "-c", preamble + "\n" + body + "\nstart"],
                              env=self.env, capture_output=True, text=True, timeout=5)

    def test_backend_failure_runs_application_cleanup_with_backend_identity(self):
        self.write("usr/share/passwall2/nftables.sh", 'stop() { echo WRONG_STOP; }; return 1\n')
        self.write("usr/share/passwall2/app.sh", '#!/bin/sh\n[ "$1" = stop ] && [ "$(cat "$TASK_ROOT/backend")" = nftables ] && touch "$TASK_ROOT/cleaned"\n', executable=True)
        result = self.app_start('''
APP_PATH="$TASK_ROOT/usr/share/passwall2"
TMP_PATH="$TASK_ROOT/absent-runtime"
mkdir() { :; }
busybox() { return 1; }
lua() { return 0; }
get_config() { :; }
config_n_get() { :; }
ulimit() { :; }
start_haproxy() { :; }
start_socks() { :; }
check_run_environment() { USE_TABLES=nftables; }
jsonfilter() { echo fixture; }
set_cache_var() { [ "$1" != USE_TABLES ] || printf '%s' "$2" > "$TASK_ROOT/backend"; }
''')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertNotIn("WRONG_STOP", result.stdout)
        self.assertTrue((self.root / "cleaned").exists())

    def test_failed_residue_cleanup_aborts_new_start(self):
        result = self.app_start('''
TMP_PATH="$TASK_ROOT/absent-runtime"
busybox() { return 0; }
logger() { :; }
stop() { return 7; }
get_config() { echo UNEXPECTED_START; }
''')
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("UNEXPECTED_START", result.stdout)


if __name__ == "__main__":
    unittest.main()
