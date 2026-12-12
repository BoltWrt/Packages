'use strict';
// Source contract: evaluate the shipped Lua expressions, then parse and execute
// the entire label-initialization script in Node. DOM and encoder values are
// fixtures here; native LuCI rendering and actual browser checks are separate.
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

function luaString(value) {
  // Lua long strings normalize CRLF. Decimal byte escapes preserve the input.
  return '"' + [...Buffer.from(value, 'utf8')]
    .map(byte => '\\' + String(byte).padStart(3, '0')).join('') + '"';
}

module.exports = function checkDropdownLabels(root) {
  const samples = [
    'ordinary label',
    '验收 备注 \'单引号\' "双引号"\n下一行',
    'Office "guest" & branch',
    'C:\\Office\\node',
    'first line\r\nsecond line',
    '普通 </script> 标签',
    '',
  ];
  let checked = 0;
  for (const [template, prefix] of [['nodes_listvalue.htm', 'lv'], ['nodes_value.htm', 'v']]) {
    const file = path.join(root, 'luasrc/view/passwall2/cbi', template);
    const html = fs.readFileSync(file, 'utf8');
    const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/g)];
    assert.equal(scripts.length, 2, 'keep the actual dropdown data and initialization scripts');
    const source = scripts[1][1];
    for (const currentLabel of samples) {
      const currentKey = 'fallback \'node\' "value"\n下一行';
      const expected = currentLabel || (prefix === 'lv' ? '( Not Set )' : currentKey);
      const values = [...new Set([currentLabel, currentKey, '( Not Set )'])];
      const encoderTable = encode => values.map(value =>
        '[' + luaString(value) + ']=' + luaString(encode(value))).join(',');
      const pcdata = value => value.replace(/&/g, '&amp;').replace(/</g, '&lt;')
        .replace(/>/g, '&gt;').replace(/"/g, '&#34;').replace(/'/g, '&#39;');
      // Native luci.jsonc escapes solidus, retaining the HTML script boundary.
      const lua = `
local json_values = {${encoderTable(value => JSON.stringify(value).replace(/\//g, '\\/'))}}
local html_values = {${encoderTable(pcdata)}}
local env = {
  cbid = 'cbid.passwall2.fixture.node', current_label = ${luaString(currentLabel)},
  current_key = ${luaString(currentKey)}, translate = function(value) return value end,
  json = {stringify = function(value) return assert(json_values[value]) end},
  pcdata = function(value) return assert(html_values[value]) end,
}
local function exact_bytes(value, expected)
  assert(#value == #expected, 'Lua fixture changed the input byte length')
  for index, byte in ipairs(expected) do
    assert(value:byte(index) == byte, 'Lua fixture changed an input byte')
  end
end
exact_bytes(env.current_label, {${[...Buffer.from(currentLabel, 'utf8')].join(',')}})
exact_bytes(env.current_key, {${[...Buffer.from(currentKey, 'utf8')].join(',')}})
${currentLabel.includes('\r\n') ? "assert(env.current_label:find(string.char(13, 10), 1, true), 'Lua fixture lost CRLF')" : ''}
local source = ${luaString(source)}
local rendered = source:gsub('<%%=(.-)%%>', function(expression)
  local evaluate = assert(loadstring('return (' .. expression .. ')'))
  setfenv(evaluate, env)
  return evaluate()
end)
io.write(rendered)
`;
      const rendered = execFileSync(process.env.LUA || 'lua5.1', ['-'], {input: lua, encoding: 'utf8'});
      assert(!rendered.includes('<%'), 'a shipped Lua expression was not evaluated');
      assert(!/<\/script[\s>]/i.test(rendered), 'an ordinary label closed the HTML script element');
      const elements = new Map();
      const context = {
        document: {getElementById(id) {
          if (!elements.has(id)) elements.set(id, {addEventListener() {}, textContent: ''});
          return elements.get(id);
        }},
        setTimeout(callback, delay) { assert.equal(delay, 100); callback(); },
        [prefix + '_registerAdaptive']() {},
        [prefix + '_ellipsisByWidth'](id, label) {
          assert.equal(id, 'cbid.passwall2.fixture.node');
          assert.equal(label, expected, 'raw UTF-8 label changed at the JavaScript boundary');
          return label;
        },
      };
      new vm.Script(rendered, {filename: template + ':label-script'}).runInNewContext(context);
      assert.equal(elements.get('cbid.passwall2.fixture.node.label').textContent, expected);
      checked++;
    }
  }
  console.log('PASS dropdown Lua/JavaScript labels: ' + checked + ' selected/fallback cases preserve quotes, line breaks, backslashes and UTF-8');
};

if (require.main === module) module.exports(process.argv[2] || path.join(__dirname, '..'));
