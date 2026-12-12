'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
let source = fs.readFileSync(path.join(__dirname, '../luasrc/view/passwall2/global/backup.htm'), 'utf8').match(/<script>([\s\S]*)<\/script>/)[1];
source = source.replace(/<%= api.url\("([^"]+)"\) %>/g,'$1').replace(/<%=token%>/g,'test-token').replace(/<%:([^%]*)%>/g,'$1');
async function scenario(mode) {
  const file = new Blob([new Uint8Array(65537)]); file.name = 'fixture.tar.gz';
  const button = {disabled:false,value:'Restore'};
  const input = {files:[file],value:'fixture.tar.gz'};
  const location = {href:'unchanged'};
  const errors = [];
  const requests = [];
  const context = {Blob, Uint8Array, FormData, URLSearchParams, btoa, console,
    document:{getElementById:id=>id==='upload-btn'?button:input},window:{location},alert:e=>errors.push(e),
    fetch:async (url, options)=>{
      const fields = Object.fromEntries(options.body.entries());requests.push(fields);
      const index = +fields.chunk_index;
      assert.equal(fields.token,'test-token');
      assert.equal(fields.total_size,'65537');
      assert.equal(fields.total_chunks,'2');
      assert.equal(Buffer.from(fields.chunk,'base64').length,index===0?65536:1);
      if (index===1) assert.equal(fields.upload_id,'a'.repeat(32));
      if (mode==='http-error') return {ok:false,status:403};
      return {ok:true,json:async()=>{
        if (mode==='json-error') throw new SyntaxError('invalid response');
        if (mode==='restore-error' && index===1) return {status:'error',message:'Cannot replace configuration'};
        return {status:'success',upload_id:'a'.repeat(32),complete:mode==='incomplete'?false:index===1,next_chunk:index+1};
      }};
    }
  };
  vm.createContext(context);vm.runInContext(source,context);context.do_upload();
  assert.equal(button.disabled,true);
  // A second click must not start another concurrent upload.
  context.do_upload();
  const deadline = Date.now() + 5000;
  while (button.disabled && Date.now() < deadline) await new Promise(resolve=>setTimeout(resolve,10));
  assert.equal(button.disabled,false,`${mode}: upload did not finish within 5 seconds`);
  if (mode==='success') {assert.equal(location.href,'log');assert.equal(requests.length,2);assert.equal(errors.length,0);}
  else {assert.equal(location.href,'unchanged');assert.equal(errors.length,1);}
}
(async()=>{for (const mode of ['success','http-error','json-error','restore-error','incomplete']) await scenario(mode);console.log('PASS backup browser contract: chunk bounds, owner ID, token, busy guard, final acknowledgement, HTTP/JSON/restore errors');})().catch(error=>{console.error(error);process.exitCode=1;});
