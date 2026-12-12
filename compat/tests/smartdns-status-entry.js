'use strict';
// Exercise the real checker against isolated Git-backed raw/prepared feeds.
// An optional directory keeps all disposable fixtures in the caller's task area.
const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const root = path.resolve(__dirname, '../..');
const modulePath = 'luci/applications/luci-app-smartdns';
const js = 'htdocs/luci-static/resources/view/smartdns/smartdns.js';
const manifest = JSON.parse(fs.readFileSync(path.join(root, 'compat/openwrt-25.12.json')));
const spec = manifest.submodules[modulePath];
const scratch = fs.mkdtempSync(path.join(process.argv[2] || os.tmpdir(), 'smartdns-entry-'));
try {
  const moduleRoot = path.join(scratch, modulePath);
  fs.mkdirSync(path.dirname(moduleRoot), { recursive: true });
  execFileSync('git', ['clone', '--quiet', '--shared', path.join(root, modulePath), moduleRoot]);
  fs.mkdirSync(path.join(scratch, 'compat/tests'), { recursive: true });
  const checker = path.join(scratch, 'compat/tests/smartdns-status.js');
  fs.copyFileSync(path.join(__dirname, 'smartdns-status.js'), checker);
  fs.writeFileSync(path.join(scratch, 'compat/openwrt-25.12.json'), JSON.stringify(manifest));
  const raw = {}, prepared = {};
  for (const [name, replacements] of Object.entries(spec.files)) {
    raw[name] = execFileSync('git', ['-C', moduleRoot, 'show', spec.commit + ':' + name], { encoding: 'utf8' });
    prepared[name] = raw[name];
    for (const [before, after] of replacements) {
      assert.equal(prepared[name].split(before).length, 2);
      prepared[name] = prepared[name].replace(before, after);
    }
  }
  function write(files) {
    for (const [name, content] of Object.entries(files)) fs.writeFileSync(path.join(moduleRoot, name), content);
  }
  function check(label, expected, message) {
    const result = spawnSync(process.execPath, [checker], { encoding: 'utf8' });
    assert.equal(result.status, expected, label + ': ' + result.stdout + result.stderr);
    assert((result.stdout + result.stderr).includes(message), label + ': expected diagnostic missing');
    console.log('PASS ' + label);
  }
  write(raw);
  check('complete raw feed', 0, 'raw source');
  write(prepared);
  check('complete prepared feed', 0, 'prepared source');
  write(raw);
  const [before, after] = spec.files[js][0];
  fs.writeFileSync(path.join(moduleRoot, js), raw[js].replace(before, after));
  check('partial JavaScript patch rejected', 1, 'unknown or partially patched');
  write(raw);
  fs.writeFileSync(path.join(moduleRoot, js), prepared[js]);
  check('mixed raw/prepared files rejected', 1, 'entirely raw or entirely prepared');
  write(raw);
  fs.appendFileSync(path.join(moduleRoot, js), '\n// unexpected edit\n');
  check('unrelated raw JavaScript edit rejected', 1, 'unknown or partially patched');
  write(prepared);
  fs.appendFileSync(path.join(moduleRoot, js), '\n// unexpected edit\n');
  check('unrelated prepared JavaScript edit rejected', 1, 'unknown or partially patched');
  write(prepared);
  fs.writeFileSync(path.join(moduleRoot, 'po/zh_Hans/smartdns.po'), raw['po/zh_Hans/smartdns.po']);
  check('mixed translation state rejected', 1, 'entirely raw or entirely prepared');
  write(prepared);
  fs.appendFileSync(path.join(moduleRoot, 'Makefile'), '\n# unexpected edit\n');
  check('unrelated package file edit rejected', 1, 'unknown or partially patched');
  write(raw);
  const target = path.join(moduleRoot, js);
  const substitute = path.join(scratch, 'substitute.js');
  fs.writeFileSync(substitute, raw[js]);
  fs.unlinkSync(target);
  fs.symlinkSync(substitute, target);
  check('symlink patch target rejected', 1, 'regular file');
  fs.unlinkSync(target);
  write(raw);
  execFileSync('git', ['-C', moduleRoot, '-c', 'user.name=SmartDNS test', '-c', 'user.email=smartdns-test@example.invalid',
    '-c', 'commit.gpgsign=false', 'commit', '--quiet', '--allow-empty', '-m', 'isolated identity negative control']);
  check('wrong submodule HEAD rejected', 1, 'manifest-locked commit');
} finally {
  fs.rmSync(scratch, { recursive: true, force: true });
}
