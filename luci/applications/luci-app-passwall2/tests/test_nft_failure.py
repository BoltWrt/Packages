"""BusyBox ash failure propagation with external command fixtures, not kernel tests.

The complete shipped nft backend and actual app start/stop functions run here.
Only unavailable router providers and the external nft/ip commands are fixtures;
real child processes and Linux pgrep exercise application teardown (the builder's
BusyBox has no pgrep applet). A private CONFIG/runtime name prevents teardown
from matching test runner source paths. Real nft kernel acceptance
must additionally run on the candidate guest.
"""
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import unittest


RUNTIME = Path(__file__).resolve().parents[1] / "root/usr/share/passwall2"


def function(file, name):
    text = (RUNTIME / file).read_text()
    start = text.index("\n" + name + "() {\n") + 1
    return text[start:text.index("\n}\n", start) + 3]


NFT = r'''#!/usr/bin/python3
import fcntl, json, os, pathlib, shlex, sys, time
root = pathlib.Path(os.environ['TASK_ROOT'])
lock = (root / 'nft.lock').open('a')
fcntl.flock(lock, fcntl.LOCK_EX)
state = json.loads((root / 'nft.json').read_text())
args = shlex.split(' '.join(sys.argv[1:]))
if args[:1] == ['-a']: args = args[1:]
batch = sys.stdin.read() if args[:1] == ['-f'] else ''
command = ' '.join(args)
query = args[:1] == ['list']
text = command + '\n' + batch
pattern = os.environ.get('NFT_FAIL_PATTERN', '')
failure = bool(pattern and pattern in text)
if os.environ.get('NFT_BUSY_SET') and args[:5] == ['delete', 'set', 'inet', 'passwall2', os.environ['NFT_BUSY_SET']]:
    failure = True
if 'ip6 daddr 192.0.2.' in text or 'ip daddr 2001:db8:' in text:
    failure = True
if 'add element inet passwall2 psw2_local {' in batch and state['sets'].get('psw2_local') == 'ipv6_addr' and '192.0.2.' in batch:
    failure = True
if failure:
    time.sleep(float(os.environ.get('NFT_FAIL_DELAY', '0')))
    print('fixture nft rejected: ' + command, file=sys.stderr)
else:
    if args[:2] == ['list', 'tables']:
        if state['table']: print('table inet passwall2')
    elif args[:2] == ['list', 'set']:
        if args[-1] not in state['sets']: sys.exit(1)
        print('set ' + args[-1] + ' { type ' + state['sets'][args[-1]] + '; }')
    elif args[:2] in (['list', 'table'], ['list', 'chains']):
        if not state['table']: sys.exit(1)
        print('table inet passwall2 {')
        for name, handle in state['chains'].items(): print(' chain ' + name + ' { # handle ' + str(handle) + '\n }')
        for name, kind in state['sets'].items(): print(' set ' + name + ' { type ' + kind + '; }')
        print('}')
    elif args[:2] == ['list', 'chain']:
        if args[-1] not in state['chains']: sys.exit(1)
        print('chain ' + args[-1] + ' {\n counter jump PSW2_DNS # handle 300\n}')
    elif args[:2] == ['add', 'set']:
        state['sets'][args[4]] = args[args.index('type') + 1].rstrip(';')
    elif args[:2] == ['add', 'chain']:
        state['chains'].setdefault(args[4], max(state['chains'].values(), default=0) + 1)
    elif args[:2] == ['delete', 'set']:
        if args[-1] not in state['sets']: failure = True
        state['sets'].pop(args[-1], None)
    elif args[:2] == ['flush', 'set']:
        if args[-1] not in state['sets']: failure = True
    elif args[:2] == ['delete', 'chain']:
        if args[-2:-1] != ['handle'] or not args[-1].isdigit(): failure = True
        else: state['chains'] = {k:v for k,v in state['chains'].items() if v != int(args[-1])}
with (root / 'nft.log').open('a') as log:
    log.write(json.dumps({'command': command, 'batch': batch, 'query': query, 'failed': failure}) + '\n')
(root / 'nft.json').write_text(json.dumps(state))
sys.exit(23 if failure else 0)
'''


PROVIDERS = r'''
CONFIG=pw2fixture
APP_PATH="$TASK_ROOT/app"
TMP_PATH="$TASK_ROOT/runtime/pw2fixture"
TMP_PATH2="$TASK_ROOT/runtime/pw2fixture_tmp"
TMP_ACL_PATH="$TMP_PATH/acl"
TMP_BIN_PATH="$TMP_PATH/bin"
TMP_SCRIPT_FUNC_PATH="$TMP_PATH/script_func"
TMP_ROUTE_PATH="$TMP_PATH/route"
LOCK_PATH="$TASK_ROOT/locks"
DEFAULT_DNSMASQ_CONF="$TMP_PATH/dnsmasq.conf"
DEFAULT_DNSMASQ_CONF_PATH="$TMP_PATH/dnsmasq.d"
ENABLED_DEFAULT_ACL=1
ENABLED_ACLS=0
PROXY_IPV6=1
TCP_PROXY_WAY=redirect
DIRECT_GID=9912
NODE=peer
ACL_JSON='{}'
uci() {
    case "$*" in
        *firewall.passwall2.path*) printf '%s\n' "$TASK_ROOT/firewall.include" ;;
        'show pw2fixture') printf "pw2fixture.peer.address='192.0.2.7'\n" ;;
    esac
}
config_n_get() {
    case "$2" in
        dns_redirect) echo 0 ;;
        accept_icmp|accept_icmpv6) echo 1 ;;
        address) printf '%s\n' "${PEER_ADDRESS:-192.0.2.7}" ;;
        port) echo 443 ;;
        *) printf '%s\n' "$3" ;;
    esac
}
first_type() { command -v "$1"; }
log_i18n() { printf '%s\n' "$*" >> "$TASK_ROOT/messages"; }
log() { log_i18n "$@"; }
i18n() { printf '%s' "$1"; }
echolog() { :; }
clean_log() { :; }
acl_node() { :; }
jsonfilter() { case "$*" in *node_order*) echo peer ;; esac; }
cat() { if [ "$1" = /usr/share/passwall2/direct_ip ]; then echo 10.0.0.0/8; else command cat "$@"; fi; }
get_local_ips() { if [ "$1" = ip4 ]; then echo 192.0.2.1; else echo 2001:db8::1; fi; }
get_wan_ips() { :; }
get_host_ip() { if [ "$1" = ipv4 ]; then echo 192.0.2.7; fi; }
lua() {
    printf '%s\n' "$*" >> "$TASK_ROOT/lua.log"
    if [ "$2" = release ]; then return "${DNS_RELEASE_STATUS:-0}"; fi
    case "$1" in
        */helper_process.lua)
            [ "${PROCESS_CLEANUP_STATUS:-0}" = 0 ] || return "$PROCESS_CLEANUP_STATUS"
            # This app-contract fixture owns these real children explicitly.
            # The helper's process selection is tested separately.
            if [ -s "$TASK_ROOT/owned.pids" ]; then
                while read -r pid; do
                    if ! kill -9 "$pid" 2>/dev/null; then kill -0 "$pid" 2>/dev/null && return 1; fi
                done < "$TASK_ROOT/owned.pids"
                rm -f "$TASK_ROOT/owned.pids"
            fi
            ;;
        */app_acl.lua)
            mkdir -p "$TMP_ACL_PATH"
            : > "$TMP_ACL_PATH/acl_node_acl_default"
            printf '{}'
            ;;
    esac
}
delete_ip2route() { :; }
stop_crontab() { :; }
get_config() { echo new-generation >> "$TASK_ROOT/generations"; }
start_haproxy() { :; }
start_socks() { :; }
check_run_environment() { USE_TABLES=nftables; }
run_process_queue() { echo new-core >> "$TASK_ROOT/generations"; }
start_crontab() { :; }
sysctl() { :; }
logger() { :; }
busybox() {
    if [ "$1" = pgrep ]; then shift; command pgrep "$@"; else command busybox "$@"; fi
}
'''


class NftFailureTests(unittest.TestCase):
    def setUp(self):
        self.busybox = shutil.which("busybox")
        self.assertTrue(self.busybox, "BusyBox ash is required")
        self.assertTrue(shutil.which("pgrep"), "Linux pgrep is required for real child teardown")
        self.temp = tempfile.TemporaryDirectory(prefix="boltwrt-nft-failure-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.children = []
        self.addCleanup(self.stop_children)
        for name in ("bin", "app", "locks", "runtime/pw2fixture/acl"):
            (self.root / name).mkdir(parents=True)
        self.runtime = self.root / "runtime/pw2fixture"
        self.state = {"table": True, "sets": {}, "chains": {"dstnat": 1, "mangle_prerouting": 2, "mangle_output": 3, "nat_output": 4}}
        self.save_state()
        self.write("bin/nft", NFT, True)
        self.write("bin/ip", '#!/bin/sh\nexit 0\n', True)
        cache = ''.join(function("utils.sh", name) for name in ("eval_cache_var", "del_cache_var", "set_cache_var", "get_cache_var"))
        self.prefix = PROVIDERS + cache
        self.write("backend.sh", self.prefix + '\naction=$1\nset -- unit\n. ' + shlex.quote(str(RUNTIME / "nftables.sh")) + '\n"$action"\n')
        self.write("app/app.sh", '#!' + self.busybox + ' ash\n' + self.prefix + function("app.sh", "start") + function("app.sh", "stop") + '\n"$1"\n', True)
        (self.root / "app/nftables.sh").symlink_to(RUNTIME / "nftables.sh")
        self.env = dict(os.environ, TASK_ROOT=str(self.root), PATH=str(self.root / "bin") + ":" + os.environ["PATH"])

    def write(self, name, text, executable=False):
        path = self.root / name
        path.write_text(text)
        if executable: path.chmod(0o755)

    def save_state(self):
        (self.root / "nft.json").write_text(json.dumps(self.state))

    def stop_children(self):
        for child in self.children:
            if child.poll() is None: child.kill()
            child.wait(timeout=5)

    def run_shell(self, action, *, app=False, **environment):
        driver = self.root / ("app/app.sh" if app else "backend.sh")
        return subprocess.run([self.busybox, "ash", str(driver), action], env=dict(self.env, **environment),
                              capture_output=True, text=True, timeout=20)

    def assert_failed_start(self, pattern, **environment):
        result = self.run_shell("start", NFT_FAIL_PATTERN=pattern, **environment)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        messages = (self.root / "messages").read_text()
        self.assertNotIn("firewall rules load complete", messages)
        self.assertFalse((self.root / "firewall.include").exists())

    def test_rule_mutator_failure_is_not_masked_by_later_logging(self):
        self.assert_failed_start("add chain inet passwall2 PSW2_DNS")

    def test_pipeline_element_failure_reaches_parent_shell(self):
        self.assert_failed_start("add element inet passwall2 psw2_local {")

    def test_background_element_failure_is_joined_before_success(self):
        self.assert_failed_start("add element inet passwall2 psw2_vps {", NFT_FAIL_DELAY="0.1")

    def test_late_mutator_failure_cannot_generate_successful_include(self):
        self.assert_failed_start("meta skgid 9912")

    def test_include_export_query_failure_is_reported(self):
        result = self.run_shell("start", NFT_FAIL_PATTERN="list table inet passwall2")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_successful_start_allows_missing_sets_and_a_peer_without_aaaa(self):
        self.write("runtime/pw2fixture/direct_node_list", "peer\n")
        result = self.run_shell("start", PEER_ADDRESS="one-family.example.com")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("firewall rules load complete", (self.root / "messages").read_text())
        self.assertIn("nft -f", (self.root / "firewall.include").read_text())
        commands = [json.loads(line) for line in (self.root / "nft.log").read_text().splitlines()]
        self.assertFalse([item for item in commands if item["failed"] and not item["query"]], commands)
        self.assertTrue(any("ip daddr 192.0.2.7 tcp dport 443" in item["command"] for item in commands))

    def test_absent_table_is_successful_stop(self):
        self.state.update(table=False, chains={})
        self.save_state()
        result = self.run_shell("stop")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        commands = [json.loads(line) for line in (self.root / "nft.log").read_text().splitlines()]
        self.assertTrue(all(item["query"] for item in commands), commands)

    def test_stop_query_failure_is_not_mistaken_for_absence(self):
        result = self.run_shell("stop", NFT_FAIL_PATTERN="list tables")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_set_query_failure_retains_existing_set_and_backend_for_retry(self):
        self.state["sets"]["psw2_local"] = "ipv4_addr"
        self.save_state()
        self.write("runtime/pw2fixture/var", 'USE_TABLES="nftables"\n')
        environment = {"NFT_FAIL_PATTERN": "list set inet passwall2 psw2_local"}
        stopped = self.run_shell("stop", app=True, **environment)
        self.assertNotEqual(stopped.returncode, 0, stopped.stdout + stopped.stderr)
        self.assertEqual(json.loads((self.root / "nft.json").read_text())["sets"], {"psw2_local": "ipv4_addr"})
        self.assertEqual((self.runtime / "var").read_text(), 'USE_TABLES="nftables"\n')
        restarted = self.run_shell("start", app=True, **environment)
        self.assertNotEqual(restarted.returncode, 0, restarted.stdout + restarted.stderr)
        self.assertFalse((self.root / "generations").exists(), "new generation launched despite an unreadable old set")
        recovered = self.run_shell("stop", app=True)
        self.assertEqual(recovered.returncode, 0, recovered.stdout + recovered.stderr)
        self.assertEqual(json.loads((self.root / "nft.json").read_text())["sets"], {})
        self.assertFalse(self.runtime.exists())

    def test_absent_resources_are_successful_stop_without_invalid_mutations(self):
        result = self.run_shell("stop")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        commands = [json.loads(line) for line in (self.root / "nft.log").read_text().splitlines()]
        self.assertFalse([item for item in commands if item["failed"] and not item["query"]], commands)

    def test_cleanup_failure_kills_children_releases_dns_and_retains_retry_backend(self):
        self.state["sets"]["psw2_local"] = "ipv6_addr"
        self.state["chains"]["PSW2_DNS"] = 10
        self.state["chains"]["PSW2_RULE"] = 11
        self.state["chains"]["foreign_guard"] = 12
        self.save_state()
        self.write("runtime/pw2fixture/var", 'USE_TABLES="nftables"\nSTALE_VALUE="old"\n')
        (self.runtime / "bin").mkdir()
        sleeper = self.runtime / "bin/sleep"
        sleeper.symlink_to(shutil.which("sleep"))
        for unused in range(2):
            self.children.append(subprocess.Popen([str(sleeper), "60"]))
        self.write("owned.pids", "".join(str(child.pid) + "\n" for child in self.children))
        result = self.run_shell("stop", app=True, NFT_BUSY_SET="psw2_local")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        for child in self.children:
            child.wait(timeout=5)
            self.assertNotEqual(child.returncode, 0)
        self.assertIn("helper_dnsmasq.lua release", (self.root / "lua.log").read_text())
        self.assertEqual((self.runtime / "var").read_text(), 'USE_TABLES="nftables"\n')
        self.assertEqual(list(self.runtime.iterdir()), [self.runtime / "var"])
        self.assertEqual(json.loads((self.root / "nft.json").read_text())["chains"]["foreign_guard"], 12)
        retry = self.run_shell("start", app=True, NFT_BUSY_SET="psw2_local")
        self.assertNotEqual(retry.returncode, 0, retry.stdout + retry.stderr)
        self.assertFalse((self.root / "generations").exists(), "new generation launched despite failed residual cleanup")
        state = json.loads((self.root / "nft.json").read_text())
        self.assertEqual(state["chains"].pop("foreign_guard"), 12)
        (self.root / "nft.json").write_text(json.dumps(state))  # Only the fixture owner releases its guard.
        recovered = self.run_shell("stop", app=True)
        self.assertEqual(recovered.returncode, 0, recovered.stdout + recovered.stderr)
        self.assertFalse(self.runtime.exists())
        self.assertEqual(json.loads((self.root / "nft.json").read_text())["sets"], {})

    def test_dns_release_failure_is_still_reported_after_successful_firewall_cleanup(self):
        self.write("runtime/pw2fixture/var", 'USE_TABLES="nftables"\n')
        result = self.run_shell("stop", app=True, DNS_RELEASE_STATUS="7")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(self.runtime.exists(), "successful backend cleanup needs no firewall retry marker")

    def test_process_cleanup_failure_retains_runtime_and_blocks_a_new_generation_until_retry(self):
        for backend in ("nftables", ""):
            with self.subTest(backend=backend):
                (self.runtime / "acl").mkdir(parents=True, exist_ok=True)
                self.write("runtime/pw2fixture/var", 'USE_TABLES="' + backend + '"\nSTALE_VALUE="old"\n')
                self.write("runtime/pw2fixture/acl/old.json", '{"owned":"old generation"}\n')
                result = self.run_shell("stop", app=True, PROCESS_CLEANUP_STATUS="7")
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue((self.runtime / "acl/old.json").exists())
                self.assertIn('PROCESS_CLEANUP_PENDING="1"', (self.runtime / "var").read_text())
                if backend:
                    self.assertIn('USE_TABLES="nftables"', (self.runtime / "var").read_text())
                self.assertIn('STALE_VALUE="old"', (self.runtime / "var").read_text())
                blocked = self.run_shell("start", app=True, PROCESS_CLEANUP_STATUS="7")
                self.assertNotEqual(blocked.returncode, 0, blocked.stdout + blocked.stderr)
                self.assertFalse((self.root / "generations").exists())
                retry = self.run_shell("stop", app=True)
                self.assertEqual(retry.returncode, 0, retry.stdout + retry.stderr)
                self.assertFalse(self.runtime.exists())

    def test_orphan_kernel_state_without_cache_fails_cleans_and_can_explicitly_retry(self):
        self.state["sets"]["psw2_local"] = "ipv6_addr"
        self.save_state()
        self.assertFalse((self.runtime / "var").exists())
        result = self.run_shell("start", app=True)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads((self.root / "nft.json").read_text())["sets"], {})
        self.assertNotIn("new-core", (self.root / "generations").read_text())
        self.assertFalse(self.runtime.exists())
        retry = self.run_shell("start", app=True)
        self.assertEqual(retry.returncode, 0, retry.stdout + retry.stderr)
        self.assertIn("new-core", (self.root / "generations").read_text())


if __name__ == "__main__":
    unittest.main(verbosity=2)
