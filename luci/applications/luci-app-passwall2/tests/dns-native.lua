-- Native libuci persistence in an isolated configuration directory. No services.
local helper, directory = assert(arg[1]), assert(arg[2])
assert(directory:match("^/tmp/boltwrt%-") and not directory:find("%.%."))
local native = require "uci"
local function write(name, value)
    local f = assert(io.open(directory .. "/" .. name, "w"))
    assert(f:write(value)); assert(f:close())
end
write("dhcp", "config dnsmasq 'main'\n option dns_redirect '1'\n list server '1.1.1.1'\n list server '/lan/10.0.0.1'\n list addnmount '/user'\n")
write("passwall2", "config global 'main'\n option enabled '0'\n")
local restarts = 0
local function cursor() return native.cursor(directory, directory .. "/saved") end
local function load()
    local env = setmetatable({arg={}}, {__index=_G})
    env._G = env
    env.require = function(name)
        if name == "uci" then return {cursor=cursor} end
        assert(name == "luci.passwall2.api")
        return {c_config="passwall2", i18n={translate=function(v) return v end},
            log=function(_, message) error(message) end,
            get_cache_var=function() return "1.1.1.1" end,
            sys={call=function(command)
                assert(command == "/etc/init.d/dnsmasq restart >/dev/null 2>&1")
                restarts = restarts + 1
                return 0
            end}}
    end
    setfenv(assert(loadfile(helper)), env)()
    return env
end
local env = load()
assert(env.begin({}))
local c = cursor()
assert(c:get("dhcp", "main", "dns_redirect") == "0")
assert(c:get("passwall2", "main", "dnsmasq_dns_redirect") == "1")
-- Simulate a process interruption after upstream removal persisted to disk.
assert(c:set("passwall2", "main", "dnsmasq_servers", {"8.8.8.8"}))
assert(c:commit("passwall2"))
assert(c:delete("dhcp", "main", "server"))
assert(c:commit("dhcp"))
env = load()
assert(env.recover({}))
c = cursor()
assert(c:get("dhcp", "main", "dns_redirect") == "1")
assert(c:get("dhcp", "main", "server")[1] == "8.8.8.8")
assert(c:get("passwall2", "main", "dnsmasq_servers") == nil)
assert(c:get("passwall2", "main", "dnsmasq_dns_redirect") == nil)
assert(c:delete("dhcp", "main", "server"))
assert(c:set("dhcp", "main", "noresolv", "1"))
assert(c:set("dhcp", "main", "resolvfile", "/user/original"))
assert(c:commit("dhcp"))
env = load()
assert(env.stretch())
assert(env.release({}))
c = cursor()
assert(c:get("dhcp", "main", "noresolv") == "1")
assert(c:get("dhcp", "main", "resolvfile") == "/user/original")
assert(c:get("dhcp", "main", "addnmount")[1] == "/user")
assert(c:get("passwall2", "main", "dnsmasq_noresolv") == nil)
assert(restarts == 3)
print("PASS native UCI: interrupted disabled startup recovery, redirect ownership, resolver restoration and unrelated mounts")
