#!/usr/bin/env python3
"""Run real Lua generators/parsers plus shell consumers in an isolated temp dir.

Requires Lua 5.1 and Bash; installs nothing and never starts router services.
"""
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile

root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
lua = shutil.which("lua5.1") or shutil.which("lua")
assert lua, "Lua 5.1 is required"
runtime = root / "root/usr/share/passwall2"


def function(file, name):
    source = (runtime / file).read_text()
    start = source.index("\n" + name + "() {\n") + 1
    end = source.index("\n}\n", start) + 3
    return source[start:end]


def shell(script, *args):
    result = subprocess.run(["bash", "-c", script, "fixture", *map(str, args)], capture_output=True)
    assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
    assert not result.stderr, result.stderr
    return result.stdout


with tempfile.TemporaryDirectory(prefix="passwall2-boundaries-") as directory:
    output = Path(directory)
    subprocess.run([lua, str(root / "tests/runtime-boundaries.lua"), str(root), directory], check=True)
    remark = (output / "expected-remark").read_bytes()
    url = (output / "expected-url").read_bytes()
    var = output / "remark/fixture/var"
    assert shell('. "$1"; printf "%s" "$node_remarks"', var) == remark
    assert shell('. "$1"; printf "%s" "$remarks"', var) == remark
    params = output / "remark/acl_node_acl_default"
    script = function("utils.sh", "eval_set_val") + """
run() {
    local remote_dns_doh
    eval_set_val "$@" || return 1
    printf '%s' "$remote_dns_doh"
}
compiled=$(cat "$1")
eval "set -- ${compiled}"
run "$@"
"""
    assert shell(script, params) == url
    invalid = function("utils.sh", "eval_set_val") + '\nif eval_set_val "$1"; then exit 9; fi\n'
    shell(invalid, 'invalid.name=1')
    print("PASS shell consumers: ordinary quoted remarks, multiline text, parameter argv and invalid names")

    # Run the complete shipped nft ACL loader against captured nft commands.
    helpers = """
log_i18n() { :; }
log() { :; }
i18n() { printf '%s' "$1"; }
acl_node() { return 0; }
jsonfilter() { printf '%s\\n' fixture; }
get_cache_var() { :; }
gen_shunt_list() { :; }
has_1_65535() { [ "$1" = 1:65535 ]; }
nft() { printf '%s\\n' "$*"; }
"""
    script = helpers + function("nftables.sh", "load_acl") + """
TMP_ACL_PATH=$1
NFTABLE_NAME='inet passwall2'
load_acl
"""
    rules = shell(script, output / "source-set").decode()
    assert "ip saddr @devices" in rules and "ip daddr @devices" not in rules, rules
    assert "PSW2_MANGLE_V6" not in rules, "IPv4 source set leaked into IPv6 rules"
    for file in ("nftables.sh", "iptables.sh"):
        failed = helpers + function(file, "load_acl") + """
acl_node() { return 1; }
if load_acl; then exit 9; fi
"""
        shell(failed)
        start = function(file, "start") + """
ENABLED_DEFAULT_ACL=1
ENABLED_ACLS=1
add_firewall_rule() { return 1; }
gen_include() { printf 'UNEXPECTED_SUCCESS'; }
if start; then exit 9; fi
"""
        assert shell(start) == b""
    print("PASS shipped ACL loader: source-set direction, IPv4 scope and startup failure propagation")

    comments = function("iptables.sh", "comment") + '\ncomment "$1"\n'
    value = shell(comments, remark.decode()).decode().strip()
    assert len(shlex.split(value)) == 4 and all(char not in value for char in "$`'\"\\;\n"), value
    command = (output / "curl-command").read_text()
    argv = shlex.split(command)
    assert argv[argv.index("--url") + 1].encode() == url
    assert argv[argv.index("-o") + 1] == "/tmp/proxy component archive.tar.gz"
    # Replace only the executable, not the generated argument syntax.
    captured = shell("curl() { printf '%s\\0' \"$@\"; }\n" + command).split(b"\0")[:-1]
    assert captured == [value.encode() for value in argv[1:]]
    for name in ("subscription-args", "rule-args"):
        args = shlex.split((output / name).read_text())
        assert "--insecure" not in args and not any(arg.startswith("-") and not arg.startswith("--") and "k" in arg[1:] for arg in args), args
    subargs = shlex.split((output / "subscription-args").read_text())
    assert subargs[subargs.index("--user-agent") + 1].encode() == remark
    print("PASS process boundaries: normal comments, exact curl argv, verified TLS flags and user agent")

print("PASS runtime boundary regression suite")
