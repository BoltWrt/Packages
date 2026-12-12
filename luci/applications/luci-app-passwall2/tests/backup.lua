-- Linux/Lua 5.1 integration tests. Writes only to the explicit /tmp fixture.
local module, fixtures, tmp = assert(arg[1]), assert(arg[2]), assert(arg[3])
assert(tmp:match('^/tmp/boltwrt%-backup%-[%w%-]+$'))
local M = assert(loadfile(module))()
local function q(s) return "'" .. s:gsub("'", "'\\''") .. "'" end
local function call(s) return os.execute(s) end
local function output(s) local f=assert(io.popen(s)); local v=f:read('*a'); f:close(); return v end
local function read(p) local f=io.open(p,'rb'); if not f then return nil end; local v=f:read('*a');f:close();return v end
local function write(p,v) local f=assert(io.open(p,'wb'));assert(f:write(v));assert(f:close());return #v end
assert(call('mkdir -p '..q(tmp))==0)
local serial, failCopy, failRename, failRollback, busy = 0, nil, nil, false, false
local fs = {}
function fs.lstat(p,field)
 local line=output('stat -c "%F|%s|%Y|%u" -- '..q(p)..' 2>/dev/null')
 local kind,size,mtime,uid=line:match('([^|]+)|(%d+)|(%d+)|(%d+)')
 if not kind then return nil end
 local st={type=({['regular file']='reg',['regular empty file']='reg',['directory']='dir',['symbolic link']='lnk'})[kind],size=tonumber(size),mtime=tonumber(mtime),uid=tonumber(uid)}
 return field and st[field] or st
end
fs.stat=fs.lstat
function fs.mkdir(p,mode) return call('mkdir -m '..tostring(mode)..' -- '..q(p)..' 2>/dev/null')==0 end
function fs.chmod(p,mode) return call('chmod '..tostring(mode)..' -- '..q(p))==0 end
function fs.copy(a,b) if failCopy and b:find(failCopy,1,true) then return false end;return call('cp -- '..q(a)..' '..q(b))==0 end
function fs.rename(a,b) if failRollback and a:find(".original-",1,true) then return false end;if failRename and b:find(failRename,1,true) and a:find('.restore-',1,true) then return false end;return os.rename(a,b) end
function fs.unlink(p) return os.remove(p) end
fs.readfile,fs.writefile=read,write
function fs.dir(p) local items={};for name in output('ls -1A -- '..q(p)):gmatch('[^\n]+') do items[#items+1]=name end;local i=0;return function() i=i+1;return items[i] end end
local function encode(v) write(tmp..'/b64.in',v);return output('base64 -w0 '..q(tmp..'/b64.in')) end
local function decode(v) write(tmp..'/b64.in',v);return output('base64 -d '..q(tmp..'/b64.in')..' 2>/dev/null') end
local function stringify(t) local v={'{'};for k,x in pairs(t) do v[#v+1]=k..'='..(type(x)=='string' and string.format('%q',x) or tostring(x))..',' end;return table.concat(v)..'}' end
local function parse(v) local f=loadstring('return '..v);if not f then return nil end;return f() end
local nativeOK,native=pcall(require,'uci')
local function cursor(config,saved)
 if nativeOK then return native.cursor(config,saved) end
 local content={}
 return {load=function(_,name) content[name]=read(config..'/'..name) or '';return not content[name]:find('unterminated',1,true) end,
 foreach=function(_,name,kind,fn) if (content[name] or ''):find('config ',1,true) then fn({['.name']='main'}) end end,
 get=function(_,name,section,option) return (content[name] or ''):match(' option '..option.." '([^']*)'") end,
 delete=function(_,name,section,option) content[name]=content[name]:gsub(' option '..option.." '[^']*'\n",'');return true end,
 commit=function(_,name) write(config..'/'..name,content[name]);return true end,unload=function() end}
end
local nixioOK,nixio=pcall(require,'nixio')
if nixioOK then
 local nativeFS=require 'nixio.fs'
 fs=setmetatable({
  copy=function(a,b) if failCopy and b:find(failCopy,1,true) then return false end;return nativeFS.copy(a,b) end,
  rename=function(a,b) if failRollback and a:find(".original-",1,true) then return false end;if failRename and b:find(failRename,1,true) and a:find('.restore-',1,true) then return false end;return nativeFS.rename(a,b) end
 },{__index=nativeFS})
 encode,decode=nixio.bin.b64encode,nixio.bin.b64decode
end
if os.getenv('BOLTWRT_REQUIRE_NATIVE_BACKUP')=='1' then assert(nativeOK and nixioOK,'native UCI and nixio required') end
local function setup()
 serial=serial+1;local root=tmp..'/case'..serial
 assert(call('mkdir -p '..q(root..'/etc/config')..' '..q(root..'/usr/share/passwall2'))==0)
 for _,name in ipairs({'etc/config/passwall2','etc/config/passwall2_server','usr/share/passwall2/domains_excluded'}) do write(root..'/'..name,'original:'..name) end
 local deps={fs=fs,root=root,base=root..'/uploads',call=call,quote=q,encode=encode,decode=decode,parse=parse,stringify=stringify,cursor=cursor,
 random=function() serial=serial+1;return string.format('%032x',serial) end,
 lock=function(path)
  if busy then return nil end
  if nixioOK then
   local f=nixio.open(path,'w',600)
   if f and f:lock('tlock') then return f end
   if f then f:close() end
   return nil
  end
  return {close=function() end}
 end}
 return M.new(deps),root,deps
end
local function unchanged(root)
 for _,name in ipairs({'etc/config/passwall2','etc/config/passwall2_server','usr/share/passwall2/domains_excluded'}) do assert(read(root..'/'..name)=='original:'..name,name..' changed after failure') end
end
local function upload(api,data,owner,foreign_resume)
 local id,result
 for i=0,math.ceil(#data/M.CHUNK)-1 do
  result=api.receive({chunk_index=i,total_chunks=math.ceil(#data/M.CHUNK),total_size=#data,chunk=encode(data:sub(i*M.CHUNK+1,(i+1)*M.CHUNK)),upload_id=id,resume_client=foreign_resume},owner or 'owner')
  id=result.upload_id
 end
 return result
end
for _,name in ipairs({'valid','multipart'}) do
 local api,root=setup();assert(upload(api,assert(read(fixtures..'/'..name..'.gz'))).complete)
 assert(read(root..'/etc/config/passwall2'):match('^config global'))
 assert(output('find '..q(root)..' -name "*.original-*" -o -name "*.restore-*"')=='')
end
for _,name in ipairs({'traversal','absolute','symlink','hardlink','duplicate','unknown','empty','invalid-uci','oversized','truncated'}) do
 local api,root=setup();local ok,err=pcall(upload,api,assert(read(fixtures..'/'..name..'.gz')))
 assert(not ok,'accepted '..name);unchanged(root);print('REJECT '..name..': '..tostring(err))
end
for _,failure in ipairs({'copy','rename'}) do
 local api,root=setup()
 if failure=='copy' then failCopy='passwall2_server.restore-' else failRename='/passwall2_server' end
 local ok=pcall(upload,api,assert(read(fixtures..'/valid.gz')))
 failCopy,failRename=nil,nil
 assert(not ok);unchanged(root)
end
do
 local api,root=setup();local data=assert(read(fixtures..'/multipart.gz'))
 local request={chunk_index=0,total_chunks=math.ceil(#data/M.CHUNK),total_size=#data,chunk=encode(data:sub(1,M.CHUNK))}
 local result=api.receive(request,'owner');assert(not result.complete and result.resume_client==nil)
 request.upload_id=result.upload_id
 assert(not pcall(api.receive,request,'other'),'cross-session accepted')
 assert(not pcall(api.receive,request,'owner'),'duplicate chunk accepted')
 request.chunk_index=2;request.chunk=encode(data:sub(2*M.CHUNK+1,3*M.CHUNK))
 assert(not pcall(api.receive,request,'owner'),'out-of-order chunk accepted')
 unchanged(root)
end
do
 local api,root=setup();assert(call('rm '..q(root..'/etc/config/passwall2')..'; ln -s /etc/shadow '..q(root..'/etc/config/passwall2'))==0)
 assert(not pcall(upload,api,assert(read(fixtures..'/valid.gz'))),'symlink target accepted')
 assert(fs.lstat(root..'/etc/config/passwall2','type')=='lnk')
end
do
 local api,root=setup();local result=api.create();assert(#assert(read(result.path))>0);result.cleanup()
 failCopy='passwall2.original-'
 assert(not pcall(upload,api,assert(read(fixtures..'/valid.gz'))));failCopy=nil;unchanged(root)
end
do
 local api,root=setup();local data=assert(read(fixtures..'/multipart.gz'))
 local request={chunk_index=0,total_chunks=math.ceil(#data/M.CHUNK),total_size=#data,chunk=encode(data:sub(1,M.CHUNK))}
 local result=api.receive(request,'owner')
 local metaPath=root..'/uploads/'..result.upload_id..'/meta'
 local meta=parse(assert(read(metaPath)));meta.created=0;write(metaPath,stringify(meta))
 request.upload_id=result.upload_id;request.chunk_index=1;request.chunk=encode(data:sub(M.CHUNK+1,2*M.CHUNK))
 assert(not pcall(api.receive,request,'owner'),'expired upload accepted')
 request.upload_id=nil;request.chunk_index=0;request.chunk=encode(data:sub(1,M.CHUNK))
 api.receive(request,'owner')
 assert(not fs.lstat(root..'/uploads/'..result.upload_id),'expired upload not collected')
 request.total_size=M.MAX_UPLOAD+1;assert(not pcall(api.receive,request,'owner'),'oversize upload accepted')
 request.total_size=#data;request.chunk='!!==';assert(not pcall(api.receive,request,'owner'),'invalid base64 accepted')
 request.chunk=encode(data:sub(1,M.CHUNK));request.upload_id='../escape';assert(not pcall(api.receive,request,'owner'),'unsafe ID accepted')
 unchanged(root)
end
do
 local api,root=setup()
 write(root..'/etc/config/passwall2',"config global 'main'\n option enabled '0'\n")
 write(root..'/etc/config/passwall2_server',"config global 'main'\n option enabled '0'\n")
 local archive=api.create();local bytes=assert(read(archive.path));archive.cleanup();assert(not fs.lstat(archive.path))
 local target,targetRoot=setup();assert(upload(target,bytes).complete)
 assert(read(targetRoot..'/etc/config/passwall2')==read(root..'/etc/config/passwall2'))
 busy=true;assert(not pcall(upload,target,bytes),'busy transaction accepted');busy=false
end
for _,active in ipairs({false,true}) do
 local api,root,deps=setup();local stops,resumes=0,0
 deps.stop=function()
  stops=stops+1;unchanged(root)
  assert(output('find '..q(root)..' -name "*.restore-*"')~='','stop happened before staging')
  assert(output('find '..q(root)..' -name "*.original-*"')=='','original snapshot predates stop')
  return true,active
 end
 deps.resume=function()resumes=resumes+1;return true end
 local result=upload(api,assert(read(fixtures..'/ownership.gz')),'owner',not active)
 assert(result.complete and result.resume_client==active,'transaction lost locally captured resume intent')
 assert(stops==1 and resumes==0)
 local config=assert(read(root..'/etc/config/passwall2'))
 assert(not config:find('dnsmasq_',1,true) and config:find('enabled',1,true),'foreign ownership survived')
end
for _,failure in ipairs({'stage','stop','replace','rollback'}) do
 local api,root,deps=setup();local stops,resumes=0,0
 local cleaned="config global 'original'\n option enabled '1'\n"
 deps.stop=function()
  stops=stops+1
  if failure=='stop' then return false end
  write(root..'/etc/config/passwall2',cleaned)
  return true
 end
 deps.resume=function()resumes=resumes+1;return true end
 if failure=='stage' then failCopy='passwall2_server.restore-' end
 if failure=='replace' or failure=='rollback' then failRename='/passwall2_server' end
 failRollback=failure=='rollback'
 local ok=pcall(upload,api,assert(read(fixtures..'/valid.gz')))
 failCopy,failRename,failRollback=nil,nil,false
 assert(not ok)
 if failure=='stage' then assert(stops==0 and resumes==0);unchanged(root)
 elseif failure=='stop' then assert(stops==1 and resumes==0,'failed stop must not start the client');unchanged(root)
 elseif failure=='replace' then
  assert(stops==1 and resumes==1 and read(root..'/etc/config/passwall2')==cleaned,'rollback used pre-stop DNS state')
 else assert(stops==1 and resumes==0);assert(output('find '..q(root)..' -name "*.original-*"')~='','rollback originals lost') end
end
print('PASS backup transactions: full/multipart, archive rejection, copy/rename rollback, sequence, owner, existing symlink, export, DNS ownership sanitization, stop/stage/rollback lifecycle; native UCI='..tostring(nativeOK)..', native nixio='..tostring(nixioOK))
