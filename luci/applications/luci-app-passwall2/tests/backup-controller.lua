-- Verify the actual controller rejects invalid HTTP requests before transactions.
local source = assert(arg[1])
local method, length, secure, failed = 'POST','100',true,false
local calls, restarts, reverts, status, response = 0,0,0,nil,nil
local http = {getenv=function(k) return k=='REQUEST_METHOD' and method or length end,
 status=function(v) status=v end,prepare_content=function() end,write=function(v) response=v end,
 formvalue=function(k) return ({token='session-token',chunk='test'})[k] end}
local api = {appname='passwall2',c_config='passwall2',fs={},log=function() end,
 uci={revert=function() reverts=reverts+1;return true end}}
local backup = {receive=function(request,owner)
 calls=calls+1;assert(owner=='session-token' and request.chunk=='test')
 if failed then error('invalid archive',0) end
 return {status='success',complete=true}
end}
local env=setmetatable({module=function() end},{__index=_G})
env.luci={jsonc={stringify=function(v)return v end,parse=function()end},
 dispatcher={test_post_security=function() return secure end},sys={call=function()restarts=restarts+1 end}}
env.require=function(name)
 return ({['luci.passwall2.api']=api,['luci.http']=http,['luci.util']={},['luci.i18n']={translate=function(v)return v end},
 ['luci.passwall2.backup']={default=function() return backup end}})[name] or error(name)
end
setfenv(assert(loadfile(source)),env)()
method='GET';env.restore_backup();assert(status==405 and calls==0)
method='POST';length='100001';env.restore_backup();assert(status==413 and calls==0)
length='100';secure=false;env.restore_backup();assert(calls==0)
secure=true;failed=true;env.restore_backup();assert(calls==1 and response.status=='error' and restarts==0 and reverts==0)
failed=false;env.restore_backup();assert(calls==2 and response.status=='success' and restarts==2 and reverts==2)
print('PASS backup HTTP boundary: POST, request bound, CSRF, no restart/revert on failure, success after complete transaction')
