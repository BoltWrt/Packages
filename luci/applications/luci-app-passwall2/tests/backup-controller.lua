-- Verify the actual controller rejects invalid HTTP requests before transactions.
local source = assert(arg[1])
local method, length, secure, failed = 'POST','100',true,false
local complete, resume_client = true, false
local calls, reverts, status, response, commands = 0,0,nil,nil,{}
local http = {getenv=function(k) return k=='REQUEST_METHOD' and method or length end,
 status=function(v) status=v end,prepare_content=function() end,write=function(v) response=v end,
 formvalue=function(k) return ({token='session-token',chunk='test'})[k] end}
local api = {appname='passwall2',c_config='passwall2',fs={},log=function() end,
 uci={revert=function() reverts=reverts+1;return true end}}
local backup = {receive=function(request,owner)
 calls=calls+1;assert(owner=='session-token' and request.chunk=='test')
 if failed then error('invalid archive',0) end
 return {status='success',complete=complete,resume_client=resume_client}
end}
local env=setmetatable({module=function() end},{__index=_G})
env.luci={jsonc={stringify=function(v)return v end,parse=function()end},
 dispatcher={test_post_security=function() return secure end},sys={call=function(command)commands[#commands+1]=command end}}
env.require=function(name)
 return ({['luci.passwall2.api']=api,['luci.http']=http,['luci.util']={},['luci.i18n']={translate=function(v)return v end},
 ['luci.passwall2.backup']={default=function() return backup end}})[name] or error(name)
end
setfenv(assert(loadfile(source)),env)()
method='GET';env.restore_backup();assert(status==405 and calls==0)
method='POST';length='100001';env.restore_backup();assert(status==413 and calls==0)
length='100';secure=false;env.restore_backup();assert(calls==0)
secure=true;failed=true;env.restore_backup();assert(calls==1 and response.status=='error' and #commands==0 and reverts==0)
failed=false;complete=false;env.restore_backup();assert(calls==2 and response.status=='success' and #commands==0 and reverts==0)
complete=true;env.restore_backup()
assert(calls==3 and response.status=='success' and response.complete and #commands==1 and reverts==2,
 'completed backup must keep a previously stopped client stopped')
assert(commands[1]:find('passwall2_server restart',1,true),'server restart was lost')
resume_client=nil;env.restore_backup()
assert(calls==4 and #commands==2 and reverts==4,'missing local resume intent must not start the client')
resume_client='true';env.restore_backup()
assert(calls==5 and #commands==3 and reverts==6,'only a boolean local resume intent may start the client')
resume_client=true;env.restore_backup()
assert(calls==6 and #commands==5 and reverts==8)
assert(commands[4]:find('/passwall2 restart',1,true) and commands[5]:find('passwall2_server restart',1,true))

-- Exercise the production default adapter's runtime-state capture, independently
-- of uploaded UCI and of the controller's synthetic transaction response.
local request, running, exitcode, service_calls = nil,false,0,{}
local adapter_fs = {
 readfile=function(name) assert(name=='/var/lock/passwall2.request');return request end,
 stat=function(name,field) assert(name=='/tmp/etc/passwall2' and field=='type');return running and 'dir' or nil end
}
local modules = {
 ['nixio']={getuid=function()return 0 end,bin={}},['nixio.fs']=adapter_fs,
 ['luci.sys']={call=function(command) service_calls[#service_calls+1]=command;return exitcode end},
 ['luci.util']={},['uci']={},['luci.jsonc']={}
}
local adapter_env=setmetatable({require=function(name)return assert(modules[name],name)end},{__index=_G})
local adapter_path=source:gsub('controller/passwall2%.lua$','passwall2/backup.lua')
assert(adapter_path~=source,'cannot locate the production backup adapter')
local adapter=setfenv(assert(loadfile(adapter_path)),adapter_env)()
adapter.new=function(deps)return deps end
for _,case in ipairs({
 {request=nil,running=false,resume=false},
 {request='12\nstop\n',running=true,resume=false},
 {request='12\nstart\n',running=false,resume=true},
 {request='12\nrestart\n',running=false,resume=true},
 {request=nil,running=true,resume=true}
}) do
 request,running,exitcode,service_calls=case.request,case.running,0,{}
 local deps=adapter.default()
 local stopped,intent=deps.stop()
 assert(stopped and intent==case.resume,'default adapter lost local runtime intent')
 assert(#service_calls==1 and service_calls[1]:find('/passwall2 stop',1,true))
 assert(deps.resume())
 assert(#service_calls==(case.resume and 2 or 1),'failure recovery ignored the captured runtime intent')
end
print('PASS backup HTTP boundary and local intent: POST, request bound, CSRF, partial/failure isolation, stopped client retained, running client resumed, default runtime adapter')
