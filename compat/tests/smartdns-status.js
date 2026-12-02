'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../..');
const manifest = JSON.parse(fs.readFileSync(path.join(root, 'compat/openwrt-25.12.json')));
const modulePath = 'luci/applications/luci-app-smartdns';
const file = 'htdocs/luci-static/resources/view/smartdns/smartdns.js';
let source = fs.readFileSync(path.join(root, modulePath, file), 'utf8');
for (const [before, after] of manifest.submodules[modulePath].files[file]) {
  assert.equal(source.split(before).length, 2, 'patch must match locked source exactly once');
  source = source.replace(before, after);
}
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
  console.log('PASS SmartDNS patched source: awaited DHCP snapshot, service query failure, DHCP query failure, stopped service');
}
run().catch(error => {console.error(error);process.exitCode=1;});
