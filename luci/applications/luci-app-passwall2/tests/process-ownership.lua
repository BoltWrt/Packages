-- Execute the shipped cleanup helper against process snapshots. These are
-- ownership/failure contract tests, not kernel or router lifecycle acceptance.
local helper=assert(arg[1])
local runtime,app="/tmp/etc/passwall2","/usr/share/passwall2"
local function clone(value)
    if type(value)~="table" then return value end
    local result={};for k,v in pairs(value) do result[k]=clone(v) end;return result
end
local function row(pid,ppid,exe,argv) return {pid=pid,ppid=ppid,exe=exe,argv=argv,start=100+pid,state="S",comm=pid==71 and "worker)name" or "process"} end
local function fixture()
    return {
        [1]=row(1,0,300,{"/bin/sh","/sbin/init"}),
        [800]=row(800,1,300,{"/bin/ash","-c","/etc/init.d/passwall2 stop; mkdir -p "..runtime.."/acl"}),
        [900]=row(900,800,200,{"lua",app.."/helper_process.lua"}),
        [10]=row(10,1,100,{runtime.."/bin/sing-box","run","-c",runtime.."/acl/a.json"}),
        [11]=row(11,1,100,{"/custom/current-sb","run","-c",runtime.."/acl/b.json"}),
        [12]=row(12,1,100,{"/custom/current-sb","run","-c",runtime.."_other/a.json"}),
        [13]=row(13,1,300,{"/bin/ash","-c","mkdir -p "..runtime.."/acl"}),
        [14]=row(14,1,100,{"/custom/current-sb","check","-c",runtime.."/acl/a.json"}),
        [20]=row(20,1,300,{"/bin/sh",app.."/monitor.sh"}),
        [21]=row(21,20,300,{"sleep","58s"}),
        [22]=row(22,20,300,{"/bin/ash","-c","probe"}),
        [23]=row(23,22,400,{"curl","https://fixture.invalid/"}),
        [30]=row(30,20,300,{"/bin/sh","/etc/rc.common","/etc/init.d/passwall2","worker"}),
        [31]=row(31,30,300,{"/bin/sh",app.."/app.sh","stop"}),
        [40]=row(40,1,300,{"/bin/sh",app.."/lease2hosts.sh"}),
        [41]=row(41,40,300,{"sleep","60"}),
        [50]=row(50,1,300,{"/bin/sh",app.."/socks_auto_switch.sh"}),
        [51]=row(51,50,300,{"sleep","6s"}),
        [52]=row(52,50,300,{"sleep","3s"}),
        [60]=row(60,1,300,{"sleep","58s"}),
        [61]=row(61,1,300,{"sleep","9s"}),
        [62]=row(62,1,300,{"sleep","6s"}),
        [70]=row(70,1,300,{"/bin/ash","-c",app.."/monitor.sh; mkdir -p "..runtime.."/acl"}),
        [71]=row(71,1,300,{"cat",runtime.."/acl/var"}),
        [80]=row(80,1,101,{"/usr/bin/xray","run","-c",runtime.."/acl/x.json"}),
        [81]=row(81,1,102,{"/usr/bin/sslocal","-c",runtime.."/acl/ss.json"}),
        [82]=row(82,1,103,{"/usr/bin/ssr-local","-c",runtime.."/acl/ssr.json"}),
        [83]=row(83,1,104,{"/usr/sbin/haproxy","-f",runtime.."/haproxy/config.cfg"}),
        [84]=row(84,1,105,{"/usr/sbin/dnsmasq","-C",runtime.."/acl/dns.conf"}),
        [85]=row(85,1,106,{"/usr/bin/chinadns-ng","-C",runtime.."/acl/china.conf"}),
        [86]=row(86,1,100,{"/custom/current-sb","run","-c",runtime.."/../outside.json"}),
    }
end
local function run(rows,options)
    options=options or {}
    local killed,errors,reads={},{},{}
    local paths={["/custom/current-sb"]=100,["/usr/bin/xray"]=101,["/usr/bin/sslocal"]=102,
        ["/usr/bin/ssr-local"]=103,["/usr/sbin/haproxy"]=104,["/usr/sbin/dnsmasq"]=105,
        ["/usr/bin/chinadns-ng"]=106,["/bin/sh"]=300,["/usr/bin/lua"]=200,["/sbin/ujail"]=500}
    if options.replaced then paths["/custom/current-sb"]=1000 end
    local fs={}
    function fs.stat(path)
        local pid=tonumber(path:match("^/proc/(%d+)/exe$"))
        if pid and options.vanished==pid then rows[pid]=nil;return nil end
        if pid and options.unreadable==pid then return nil end
        local inode=pid and rows[pid] and rows[pid].state~="Z" and rows[pid].exe or paths[path]
        return inode and {dev=1,ino=inode} or nil
    end
    function fs.readfile(path)
        local pid,kind=path:match("^/proc/(%d+)/([^/]+)$");pid=tonumber(pid)
        local r=rows[pid];if not r then return nil end
        if kind=="stat" then
            reads[pid]=(reads[pid] or 0)+1
            if options.reused==pid and reads[pid]>1 then r.start=r.start+1000 end
            local fields={r.state,r.ppid};for i=3,19 do fields[i]=0 end;fields[20]=r.start
            return pid.." ("..r.comm..") "..table.concat(fields," ").."\n"
        elseif kind=="cmdline" then return table.concat(r.argv,"\0").."\0" end
    end
    function fs.dir(path)
        assert(path=="/proc")
        local pids={};for pid in pairs(rows) do pids[#pids+1]=pid end;table.sort(pids)
        local i=0;return function() i=i+1;return pids[i] and tostring(pids[i]) end
    end
    local code
    local env=setmetatable({arg={runtime,app,"/custom/current-sb","/usr/bin/xray","/usr/bin/sslocal",
        "/usr/bin/ssr-local","/usr/sbin/haproxy","/usr/sbin/dnsmasq","/usr/bin/chinadns-ng"},
        io={stderr={write=function(_,message) errors[#errors+1]=message end}},
        os={exit=function(status) code=status end},require=function(name)
            if name=="nixio.fs" then return fs end
            assert(name=="nixio")
            return {const={SIGSTOP=19,SIGCONT=18},getpid=function() return 900 end,nanosleep=function() end,kill=function(pid,signal)
                if signal==19 then
                    rows[pid].state="T"
                    if options.changed_exe==pid then rows[pid].exe=999 end
                    if options.became_control==pid then rows[pid].argv={"/bin/sh",app.."/app.sh","stop"} end
                    return true
                elseif signal==18 then rows[pid].state="S";return true end
                assert(signal==9);killed[#killed+1]=pid
                if options.denied==pid then return nil end
                if options.refork and pid==21 and rows[20].state~="T" then rows[99]=row(99,20,300,{"sleep","58s"}) end
                if options.stuck~=pid then rows[pid].state="Z" end
                return true
            end}
        end}, {__index=_G})
    setfenv(assert(loadfile(helper)),env)()
    return code,killed,errors
end
local function contains(list,value) for _,v in ipairs(list) do if v==value then return true end end;return false end
local code,killed=run(fixture());assert(code==0)
for _,pid in ipairs({10,11,20,21,22,23,40,41,50,51,52,80,81,82,83,84,85}) do assert(contains(killed,pid),"managed target retained: "..pid) end
for _,pid in ipairs({1,800,900,12,13,14,30,31,60,61,62,70,71,86}) do assert(not contains(killed,pid),"unowned/control target killed: "..pid) end
for _,pair in ipairs({{21,20},{23,22},{22,20},{41,40},{51,50}}) do
    local positions={};for i,pid in ipairs(killed) do positions[pid]=i end
    assert(positions[pair[1]]<positions[pair[2]],"child must stop before parent")
end
code,killed=run(fixture(),{replaced=true})
assert(code==0 and contains(killed,10) and contains(killed,11),"atomic replacement lost the running generation")
local refork=fixture();code=run(refork,{refork=true})
assert(code==0 and not refork[99],"sleep cleanup allowed its parent to fork a replacement")
local changed=fixture();code,killed=run(changed,{became_control=22})
assert(code==0 and changed[22].state=="S" and not contains(killed,22) and not contains(killed,23),"new control role was not resumed and pruned")
local stopped=fixture();stopped[30].state="T";code,killed=run(stopped)
assert(code==0 and stopped[30].state=="T" and not contains(killed,30),"pre-existing stopped control was altered")
code,killed=run(fixture(),{vanished=10});assert(code==0 and not contains(killed,10),"normal disappearance was treated as a live failure")
code,killed=run(fixture(),{unreadable=10});assert(code==1 and not contains(killed,10),"unreadable live owned executable was ignored")
for _,failure in ipairs({"denied","stuck","changed_exe"}) do
    local rows=fixture();local options={[failure]=21}
    code,killed=run(rows,options);assert(code==1 and not contains(killed,20),failure..": failed child lost its retry parent")
    code=run(rows);assert(code==0,"explicit cleanup retry failed")
end
code,killed=run(fixture(),{reused=10});assert(code==0 and not contains(killed,10),"reused PID was signaled")
local roles={"app.sh","subscribe.lua","rule_update.lua","tasks.sh","server_app.lua"}
for _,name in ipairs(roles) do
    local rows=fixture();rows[30].argv={name:match("%.lua$") and "lua" or "/bin/sh",app.."/"..name}
    rows[30].exe=name:match("%.lua$") and 200 or 300
    code,killed=run(rows);assert(code==0 and not contains(killed,30) and not contains(killed,31))
end
local rows=fixture();rows[30].exe=500;rows[30].argv={"/sbin/ujail"}
code,killed=run(rows);assert(code==0 and not contains(killed,30) and not contains(killed,31))
print("PASS shipped process cleanup: executable/config ownership, symlinks, caller/data and sleep isolation, control pruning, leaf order, failure/retry and PID replacement")
