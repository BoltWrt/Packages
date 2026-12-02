-- Run through runtime-boundaries.py with Lua 5.1. Execute the shipped ACL
-- compiler and URI parser; only UCI, process and filesystem services are stubbed.
local root, output = assert(arg[1]), assert(arg[2])
getmetatable("").__mod = function(format, values)
    return string.format(format, unpack(type(values)=="table" and values or {values}))
end
local function read(path)
    local file = assert(io.open(path, "rb")); local value = file:read("*a"); file:close(); return value
end
local function write(path, value)
    local file = assert(io.open(path, "wb")); file:write(value); file:close()
end
local function quote(value) return "'" .. value:gsub("'", "'\\''") .. "'" end
local function copy(value)
    if type(value) ~= "table" then return value end
    local result = {}; for key, item in pairs(value) do result[key] = copy(item) end; return result
end
local remark = "Office 'guest' \"Wi-Fi\"\nsecond floor"
local dns_url = "https://resolver.example/dns-query?region=office&group=guest"
local function acl(label, options)
    local plan, logs = nil, {}
    local directory = output .. "/" .. label
    local sections = {
        ["@global[0]"] = {enabled=options.enabled or "0", acl_enable="1", node=options.missing and nil or "fixture_node", localhost_proxy="0", client_proxy="0"},
        ["@global_forwarding[0]"] = {tcp_redir_ports="443", udp_redir_ports="53"},
        fixture_node = {[".name"]="fixture_node", [".type"]="nodes", type="Xray", remarks=remark},
    }
    if options.missing then sections["@global[0]"].node = nil end
    local rules = {{[".name"]="fixture", enabled="1", mode=options.mode or "2", remarks=remark,
        node=options.stale_node and "fixture_node" or nil, sources={"ipset:devices"},
        boltwrt_401_legacy_acl=options.legacy and "1" or nil,
        boltwrt_401_inherit_ports=options.legacy and {"tcp_redir_ports"} or nil}}
    if options.second then rules[2] = copy(rules[1]); rules[2][".name"] = "second" end
    sections["@global[0]"].remote_dns_doh = dns_url
    local next_port = 12000
    local api = {
        TMP_ACL_PATH=directory, util={shellquote=quote},
        fs={mkdirr=function(path) assert(os.execute("mkdir -p " .. quote(path)) == 0) end}, sys={}, uci={},
        i18n={translatef=function(value) return value end}, log=function(_, value) logs[#logs+1]=value end,
        jsonc={stringify=function(value) plan=value; return "{}" end},
        uci_get_c=function(id, key) local value=sections[id]; return key and value and value[key] or (not key and value or nil) end,
        uci_foreach_c=function(kind, callback) assert(kind=="acl_rule"); for _, value in ipairs(rules) do callback(value) end end,
        get_new_port=function() next_port=next_port+1; return next_port end,
        parseDNS=function() return "1.1.1.1", "53" end, set_cache_var=function() end,
        iprange=function() return false end, ip_or_mac=function() return nil end,
    }
    local env=setmetatable({require=function(name) assert(name=="luci.passwall2.api"); return api end, print=function() end}, {__index=_G})
    setfenv(assert(loadfile(root .. "/root/usr/share/passwall2/app_acl.lua")), env)()
    return plan, logs
end
local plan=acl("remark", {second=true, stale_node=true})
assert(#plan.node_order==1 and plan.node_order[1]=="acl_default", "new inherited ACL did not start exactly one shared node")
assert(plan.acl[1].use=="acl_default" and plan.acl[1].node==nil, "stale explicit node displaced inherited selection")
assert(plan.node.acl_default.enabled=="1")
plan=acl("legacy-off", {legacy=true})
assert(#plan.node_order==0 and #plan.acl==1, "legacy ACL changed global-off intent")
plan=acl("legacy-on", {legacy=true, enabled="1"})
assert(#plan.node_order==1 and plan.acl[1].tcp_redir_ports=="443", "legacy inherited ports stopped following global config")
local logs
plan,logs=acl("missing", {missing=true})
assert(#plan.node_order==0 and #plan.acl==1 and #logs==1, "missing global node was not safely skipped and reported")
plan=acl("source-set", {missing=true, mode="0"})
assert(plan.acl[1].tcp_no_redir_ports=="1:65535")
write(output .. "/expected-remark", remark)
write(output .. "/expected-url", dns_url)
print("PASS shipped ACL compiler: new/legacy global-off intent, shared node, missing node and remark fields")

-- Load definitions and parser initialization, stopping before the CLI dispatcher.
-- No parser logic is duplicated in the fixture.
local source=read(root .. "/root/usr/share/passwall2/subscribe.lua"):gsub("^#![^\n]*\n", "")
source=assert(source:match("^(.-)\nif arg%[1%] == \"start\" then")) .. "\nreturn processData, curl\n"
local commands, last_args = {}, nil
local function split(value, separator)
    local result={}; if not value then return result end
    local offset=1
    while true do
        local first,last=value:find(separator, offset)
        if not first then result[#result+1]=value:sub(offset); break end
        result[#result+1]=value:sub(offset,first-1); offset=last+1
    end
    return result
end
local lock={lock=function() return true end, write=function() end, seek=function() end, close=function() end}
local api={c_config="passwall2", LOCK_PREFIX="/unused", CACHE_PATH="/unused", util={shellquote=quote},
    uci={revert=function() end}, uci_get_c=function() end, uci_foreach_c=function() end,
    get_valid_nodes=function() return {} end, is_finded=function() return true end, finded_com=function() return true end,
    get_core=function() return "sing-box" end, log=function() end,
    nixio={open=function() return lock end, open_flags=function() return 0 end},
    i18n={translate=function(value) return value end, translatef=function(value) return value end},
    fs={}, jsonc={}, datatypes={}, split=split,
    UrlDecode=function(value) return (value or ""):gsub("%%(%x%x)",function(hex) return string.char(tonumber(hex,16)) end) end,
    gen_random_char=function() return "fixture" end,
    curl_auto=function(url,file,args) last_args=args; return 0,"200" end,
}
local env=setmetatable({arg={"fixture"}, luci={sys={call=function(command) commands[#commands+1]=command; return 0 end}},
    loadfile=function() return function() end end,
    require=function(name) if name=="luci.passwall2.api" then return api end return {} end}, {__index=_G})
local parse,download=setfenv(assert(loadstring(source)),env)()
local function tls(query, subscription)
    return assert(parse("hy2", "secret@node.example:443?" .. (query or "") .. "#fixture", "1", "fixture", subscription)).tls_allowInsecure
end
assert(tls()=="0" and tls("", {})=="0", "manual/missing subscription fields disabled certificate validation")
assert(tls("", {allowInsecure="0"})=="0" and tls("", {allowInsecure="1"})=="1")
assert(tls("insecure=0", {allowInsecure="1"})=="0" and tls("insecure=1", {allowInsecure="0"})=="1", "explicit link intent lost")
assert(tls("insecure=unexpected")=="0", "malformed flag disabled certificate validation")
download(dns_url, "/unused", remark)
write(output .. "/subscription-args", table.concat(last_args," "))
print("PASS shipped subscription parser: secure missing defaults and explicit link/subscription precedence")

local rule_source=read(root .. "/root/usr/share/passwall2/rule_update.lua"):gsub("^#![^\n]*\n", "")
rule_source=assert(rule_source:match("^(.-)\nlocal function non_file_check")) .. "\nreturn curl\n"
local rule_env=setmetatable({arg={"fixture"}, require=function(name) assert(name=="luci.passwall2.api"); return api end}, {__index=_G})
local rule_download=setfenv(assert(loadstring(rule_source)),rule_env)()
rule_download(dns_url, "/tmp/proxy component archive.tar.gz")
write(output .. "/rule-args", table.concat(last_args," "))

-- Exercise the actual common curl command builder with capturing process I/O.
local api_source=read(root .. "/luasrc/passwall2/api.lua")
local builder=assert(api_source:match("(function curl_base%b()%s*.-)\nfunction curl_proxy"))
local curl_env={clone=copy, table_join=function(value) return table.concat(value," ") end, util={shellquote=quote},
    exec_call=function(command) return command end, exec_call_as_gid=function(command) return command end}
setfenv(assert(loadstring(builder)),curl_env)()
local args={"-fsL"}
local command=curl_env.curl_base(dns_url, "/tmp/proxy component archive.tar.gz", args)
assert(#args==1, "curl mutated a reusable caller argument list")
write(output .. "/curl-command", command)
print("PASS common curl command builder: quoted URL/output and reusable arguments")
