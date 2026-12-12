-- Exercise the actual outbound generator. No network, core binary or UCI mock
-- is used to claim a handshake; the full-system fixture covers that separately.
local source=assert(arg[1])
local version="1.14.4"
package.preload["luci.passwall2.api"]=function()
    return {CACHE_PATH="/tmp",fs={},sys={},jsonc={},datatypes={hostname=function() return false end},
        get_app_version=function() return version end,
        compare_versions=function(a,operator,b)
            local function number(v)
                local x,y,z=v:match("^(%d+)%.(%d+)%.(%d+)")
                return tonumber(x)*1000000+tonumber(y)*1000+tonumber(z)
            end
            assert(operator==">=")
            return number(a)>=number(b)
        end,
        sha256_xray_sb=function(value) assert(value=="test-pin"); return "converted-pin" end,
    }
end
local function generate(options)
    local node={[".name"]="fixture",type="sing-box",protocol="trojan",address="192.0.2.1",port="443",tls="1",password="fixture-password"}
    for key,value in pairs(options or {}) do node[key]=value end
    return require("luci.passwall2.util_sing-box").gen_outbound("fixture",node)
end
dofile(source)
assert(generate().tls.insecure==false, "default TLS verification disabled")
assert(generate({tls_allowInsecure="1"}).tls.insecure==true, "explicit existing user choice changed")
local ok,err=pcall(generate,{tls_pinSHA256="test-pin"})
assert(not ok and err:find("requires Sing%-Box 1.15"), "unsupported pin silently weakened TLS")
version="1.15.0"
dofile(source)
local supported=generate({tls_pinSHA256="test-pin"})
assert(supported.tls.certificate_sha256[1]=="converted-pin")
assert(supported.tls.insecure==false)
print("PASS real Sing-Box generator: normal verification, explicit user choice, unsupported pin rejected, supported pin emitted")

-- Exercise both DoH consumers with the shipped URL parser. Router services are
-- stubbed here; native libuci generation and core validation run separately.
local file=assert(io.open(source:gsub("util_sing%-box.lua$", "api.lua"), "rb"))
local api_source=file:read("*a"); file:close()
local parser=assert(api_source:match("(function parseURL%b()%s*.-)\nfunction compare_versions"))
local parser_env={tonumber=tonumber}
setfenv(assert(loadstring(parser)),parser_env)()
local api=require("luci.passwall2.api")
api.parseURL=parser_env.parseURL
api.datatypes.hostname=function(value) return value=="proxy.fixture.invalid" end
api.sys.exec=function() return "" end
api.cacheFileCompareToLogic=function() return true end
api.uci_foreach_c=function(kind) assert(kind=="shunt_rules") end
local cases={
    {"https://resolver.example/dns-query", "/dns-query"},
    {"https://resolver.example/dns-query?region=office&group=guest%2Fbranch", "/dns-query?region=office&group=guest%2Fbranch"},
    {"https://resolver.example/dns-query?region=office#ordinary-fragment", "/dns-query?region=office"},
    {"https://resolver.example/dns-query#fragment?not-a-query", "/dns-query"},
    {"https://resolver.example", nil},
}
for _,case in ipairs(cases) do
    local node={[".name"]="fixture",[".type"]="nodes",type="sing-box",protocol="socks",
        address="proxy.fixture.invalid",port="1080",domain_resolver="https",domain_resolver_dns_https=case[1]}
    api.uci_get_c=function(id) if id=="fixture" then return node end end
    local config
    api.jsonc.stringify=function(value) if value.outbounds then config=value end; return "{}" end
    dofile(source)
    require("luci.passwall2.util_sing-box").gen_config({flag="fixture",node="fixture",no_run="1",
        local_socks_port="1081",dns_listen_port="15353",remote_dns_doh_url=case[1]})
    local seen={}
    for _,server in ipairs(assert(config).dns.servers) do
        if server.tag=="remote" or server.tag=="fixture_dns" then
            assert(server.server=="resolver.example" and server.server_port==443)
            assert(server.path==case[2], "DoH path/query changed: " .. tostring(server.path))
            seen[server.tag]=true
        end
    end
    assert(seen.remote and seen.fixture_dns, "both DoH consumers are required")
end
local no_path=api.parseURL("https://resolver.example?region=office#fragment")
assert(no_path.hostname=="resolver.example" and no_path.pathname=="" and no_path.search=="?region=office")
local ipv6=api.parseURL("https://[2001:db8::1]:8443/dns-query?region=office")
assert(ipv6.hostname=="2001:db8::1" and ipv6.port==8443 and ipv6.pathname=="/dns-query" and ipv6.search=="?region=office")
print("PASS real Sing-Box DoH generators: global and node query paths, encoded query, fragment exclusion and unchanged no-query paths")
