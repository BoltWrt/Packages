'use strict';
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../..');
const manifest = JSON.parse(fs.readFileSync(path.join(root, 'compat/openwrt-25.12.json')));
const modulePath = 'luci/applications/luci-app-smartdns';
const file = 'htdocs/luci-static/resources/view/smartdns/smartdns.js';
const moduleRoot = path.join(root, modulePath);
const spec = manifest.submodules[modulePath];
const git = (...args) => execFileSync('git', ['-C', moduleRoot, ...args], { encoding: 'utf8' });
assert.equal(git('rev-parse', 'HEAD').trim(), spec.commit, 'SmartDNS must use the manifest-locked commit');
let source;
const states = new Set();
for (const [name, replacements] of Object.entries(spec.files)) {
  const target = path.join(moduleRoot, name);
  assert(fs.lstatSync(target).isFile(), 'patch target must be a regular file: ' + name);
  const original = git('show', spec.commit + ':' + name);
  let patched = original;
  for (const [before, after] of replacements) {
    assert.equal(patched.split(before).length, 2, 'patch must match locked source exactly once: ' + name);
    patched = patched.replace(before, after);
  }
  const current = fs.readFileSync(target, 'utf8');
  assert(current === original || current === patched, 'unknown or partially patched SmartDNS source: ' + name);
  states.add(current === original ? 'raw' : 'prepared');
  if (name === file) source = patched;
}
assert.equal(states.size, 1, 'SmartDNS files must be entirely raw or entirely prepared');
assert.equal(typeof source, 'string', 'SmartDNS JavaScript patch is missing');
new Function(source);
const functions = source.slice(source.indexOf('function getServiceStatus()'), source.indexOf('function isSmartdnsUiAvailable()'));
async function run() {
  let serviceError = false, dhcpError = false, running = true, servers = ['8.8.8.8'], loads = 0;
  const uci = {
    unload() { servers = undefined; },
    async load() { loads++; await Promise.resolve(); if (dhcpError) throw Error('timeout'); servers = ['127.0.0.1#6053']; },
    get_first(config, section, key) {
      return config === 'dhcp' ? servers : { auto_set_dnsmasq: '1', port: '6053', enabled: '1' }[key];
    }
  };
  const call = async () => { if (serviceError) throw Error('timeout'); return {smartdns:{instances:{smartdns:{running}}}}; };
  const api = new Function('callServiceList','conf','uci','_','window',functions + ';return {query:smartdnsServiceStatus,render:smartdnsRenderStatus};')(call,'smartdns',uci,s=>s,{});
  let html = api.render(await api.query());
  assert(html.includes('RUNNING') && !html.includes('Failure'));
  assert.equal(loads,1);
  serviceError = true;
  html = api.render(await api.query());
  assert(html.includes('Unable to query') && !html.includes('NOT RUNNING'));
  serviceError = false; dhcpError = true;
  html = api.render(await api.query());
  assert(html.includes('Unable to query') && !html.includes('Forwarded'));
  dhcpError = false; running = false;
  assert(api.render(await api.query()).includes('NOT RUNNING'));
  console.log('PASS SmartDNS ' + [...states][0] + ' source: awaited DHCP snapshot, service query failure, DHCP query failure, stopped service');
}
run().catch(error => {console.error(error);process.exitCode=1;});
