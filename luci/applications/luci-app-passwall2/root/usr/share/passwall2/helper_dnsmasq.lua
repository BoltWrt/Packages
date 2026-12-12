local api = require "luci.passwall2.api"
local c_config = api.c_config
-- DNS startup state is internal, not a LuCI configuration apply.
-- A native cursor keeps these commits out of RPC config.change/reload events.
local uci = require("uci").cursor()
local sys = api.sys
local jsonc = api.jsonc
local fs = api.fs
local datatypes = api.datatypes
local TMP = {}

local function tinsert(table_name, val)
	if table_name and type(table_name) == "table" then
		if not TMP[table_name] then
			TMP[table_name] = {}
		end
		if TMP[table_name][val] then
			return false
		end
		table.insert(table_name, val)
		TMP[table_name][val] = true
		return true
	end
	return false
end

local function get_servers(config, section, option)
	local servers = uci:get(config, section, option)
	if type(servers) == "string" then
		return servers ~= "" and {servers} or {}
	end
	return servers or {}
end

local function merge_servers(current, backup)
	local servers = {}
	for _, server in ipairs(current) do
		tinsert(servers, server)
	end
	for _, server in ipairs(backup) do
		tinsert(servers, server)
	end
	return servers
end

local function prepare_servers()
	local servers = get_servers("dhcp", "@dnsmasq[0]", "server")
	local domain_servers = {}
	for _, server in ipairs(servers) do
		if server:find("/", 1, true) then
			tinsert(domain_servers, server)
		end
	end
	if #domain_servers == #servers then
		return true
	end

	local backup = merge_servers(servers, get_servers(c_config, "@global[0]", "dnsmasq_servers"))
	if not (uci:set(c_config, "@global[0]", "dnsmasq_servers", backup) and uci:commit(c_config)) then
		return false
	end
	if #domain_servers == 0 then
		return uci:delete("dhcp", "@dnsmasq[0]", "server") and uci:commit("dhcp")
	end
	return uci:set("dhcp", "@dnsmasq[0]", "server", domain_servers) and uci:commit("dhcp")
end

local function restore_servers()
	local backup = get_servers(c_config, "@global[0]", "dnsmasq_servers")
	if #backup == 0 then
		return true
	end
	-- Include DHCP changes made while dnsmasq was restarting.
	uci:unload("dhcp")
	local servers = merge_servers(get_servers("dhcp", "@dnsmasq[0]", "server"), backup)
	if not (uci:set("dhcp", "@dnsmasq[0]", "server", servers) and uci:commit("dhcp")) then
		return false
	end
	return uci:delete(c_config, "@global[0]", "dnsmasq_servers") and uci:commit(c_config)
end

local function set_option(config, option, value)
	local section = config == "dhcp" and "@dnsmasq[0]" or "@global[0]"
	if value == nil then
		return uci:get(config, section, option) == nil or uci:delete(config, section, option)
	end
	return uci:set(config, section, option, value)
end

-- Runtime ownership is recorded before changing DHCP. Keep it until DHCP has
-- been restored so a failed stop or power loss can be recovered at next boot.
local function restore_settings()
	uci:unload("dhcp")
	local redirect = uci:get(c_config, "@global[0]", "dnsmasq_dns_redirect")
	local noresolv = uci:get(c_config, "@global[0]", "dnsmasq_noresolv")
	if not redirect and not noresolv then return true end
	if redirect and uci:get("dhcp", "@dnsmasq[0]", "dns_redirect") == "0" then
		if not set_option("dhcp", "dns_redirect", redirect) then return false end
	end
	if noresolv and uci:get("dhcp", "@dnsmasq[0]", "noresolv") == nil
		and uci:get("dhcp", "@dnsmasq[0]", "resolvfile") == uci:get(c_config, "@global[0]", "dnsmasq_runtime_resolvfile") then
		local original = uci:get(c_config, "@global[0]", "dnsmasq_resolvfile")
		if not (set_option("dhcp", "noresolv", noresolv)
			and set_option("dhcp", "resolvfile", original ~= "" and original or nil)) then return false end
	end
	if not uci:commit("dhcp") then return false end
	for _, option in ipairs({"dnsmasq_dns_redirect", "dnsmasq_noresolv", "dnsmasq_resolvfile", "dnsmasq_runtime_resolvfile"}) do
		if not set_option(c_config, option, nil) then return false end
	end
	return uci:commit(c_config)
end

local function mount_path(var, add)
	local path = var["TMP_DNSMASQ_PATH"] or "/tmp/etc/passwall2/acl/acl_default_dnsmasq.d"
	-- This lifecycle owns one mount; never consume an arbitrary caller path.
	if path ~= "/tmp/etc/passwall2/acl/acl_default_dnsmasq.d" then return false end
	uci:unload("dhcp")
	local current = get_servers("dhcp", "@dnsmasq[0]", "addnmount")
	local values, found = {}, false
	for _, value in ipairs(current) do
		if value == path then found = true else values[#values + 1] = value end
	end
	if found == add then return true end
	if add then values[#values + 1] = path end
	return set_option("dhcp", "addnmount", #values > 0 and values or nil) and uci:commit("dhcp")
end

local function mark_restart_pending()
	if uci:get(c_config, "@global[0]", "dnsmasq_restart_pending") == "1" then return true end
	return set_option(c_config, "dnsmasq_restart_pending", "1") and uci:commit(c_config)
end

function recover(var)
	local pending = #get_servers(c_config, "@global[0]", "dnsmasq_servers") > 0
		or uci:get(c_config, "@global[0]", "dnsmasq_dns_redirect") ~= nil
		or uci:get(c_config, "@global[0]", "dnsmasq_noresolv") ~= nil
		or uci:get(c_config, "@global[0]", "dnsmasq_restart_pending") == "1"
	for _, path in ipairs(get_servers("dhcp", "@dnsmasq[0]", "addnmount")) do
		if path == "/tmp/etc/passwall2/acl/acl_default_dnsmasq.d" then pending = true end
	end
	if not pending then return true end
	-- Persist the restart obligation before restoring/removing ownership keys.
	-- A failed restart or interrupted process must remain retryable when disabled.
	if not (mark_restart_pending() and restore_servers() and restore_settings() and mount_path(var, false)) then
		api.log(0, "Failed to recover dnsmasq runtime settings; recovery state retained.")
		return false
	end
	return restart({LOG = "0"})
end

function begin(var)
	if uci:get("dhcp", "@dnsmasq[0]", "dns_redirect") ~= "1" then return true end
	if not (set_option(c_config, "dnsmasq_dns_redirect", "1") and uci:commit(c_config)
		and set_option("dhcp", "dns_redirect", "0") and uci:commit("dhcp")) then
		api.log(0, "Failed to prepare dnsmasq redirect settings.")
		return false
	end
	return restart(var)
end

function release(var)
	if not (mark_restart_pending() and restore_servers() and restore_settings() and mount_path(var, false)) then
		api.log(0, "Failed to release dnsmasq runtime settings; recovery state retained.")
		return false
	end
	return restart(var)
end

function stretch()
	if uci:get("dhcp", "@dnsmasq[0]", "noresolv") ~= "1" then
		return true
	end
	local servers = merge_servers(get_servers("dhcp", "@dnsmasq[0]", "server"),
		get_servers(c_config, "@global[0]", "dnsmasq_servers"))
	for _, server in ipairs(servers) do
		if not server:find("/", 1, true) then
			return true
		end
	end

	local resolvfile = "/tmp/resolv.conf.d/resolv.conf.auto"
	local file = io.open(resolvfile, "r")
	if file then
		local size = file:seek("end")
		file:close()
		if size == 0 then
			resolvfile = "/tmp/resolv.conf.auto"
		end
	else
		resolvfile = "/tmp/resolv.conf.auto"
	end
	if not (set_option(c_config, "dnsmasq_noresolv", "1")
		and set_option(c_config, "dnsmasq_resolvfile", uci:get("dhcp", "@dnsmasq[0]", "resolvfile") or "")
		and set_option(c_config, "dnsmasq_runtime_resolvfile", resolvfile) and uci:commit(c_config)
		and uci:delete("dhcp", "@dnsmasq[0]", "noresolv")
		and uci:set("dhcp", "@dnsmasq[0]", "resolvfile", resolvfile) and uci:commit("dhcp")) then
		api.log(0, "Failed to update dnsmasq resolver settings.")
		return false
	end
	return true
end

function restart(var)
	local LOG = var["LOG"]
	if sys.call("/etc/init.d/dnsmasq restart >/dev/null 2>&1") ~= 0 then
		api.log(0, "Failed to restart dnsmasq service.")
		return false
	end
	if uci:get(c_config, "@global[0]", "dnsmasq_restart_pending") ~= nil
		and not (set_option(c_config, "dnsmasq_restart_pending", nil) and uci:commit(c_config)) then
		api.log(0, "Failed to complete dnsmasq recovery state.")
		return false
	end
	if LOG == "1" then
		api.log(0, api.i18n.translate("Restart dnsmasq service."))
	end
	return true
end

function logic_restart(var)
	if var["TMP_DNSMASQ_PATH"] and not mount_path(var, true) then
		api.log(0, "Failed to attach dnsmasq runtime configuration.")
		return false
	end
	local default_dns = api.get_cache_var("DEFAULT_DNS")
	if default_dns and not prepare_servers() then
		api.log(0, "Failed to prepare dnsmasq upstreams.")
		return false
	end

	local status = sys.call("/etc/init.d/dnsmasq restart >/dev/null 2>&1")
	local restored = not default_dns or restore_servers()
	if not restored then
		api.log(0, "Failed to restore dnsmasq upstreams.")
	end
	if status ~= 0 then
		api.log(0, "Failed to restart dnsmasq service.")
	elseif var["LOG"] == "1" then
		api.log(0, api.i18n.translate("Restart dnsmasq service."))
	end
	return status == 0 and restored
end

function copy_instance(var)
	local LISTEN_PORT = var["LISTEN_PORT"]
	local TMP_DNSMASQ_PATH = var["TMP_DNSMASQ_PATH"]
	local conf_lines = {}
	local DEFAULT_DNSMASQ_CFGID = sys.exec("echo -n $(uci -q show dhcp.@dnsmasq[0] | awk 'NR==1 {split($0, conf, /[.=]/); print conf[2]}')")

	local conf_file = "/var/etc/dnsmasq.conf." .. DEFAULT_DNSMASQ_CFGID

	local retry = 5
	while not fs.access(conf_file) and retry > 0 do
		api.nixio.nanosleep(1, 0)
		retry = retry - 1
	end

	if fs.access(conf_file) then
		for line in io.lines(conf_file) do
			local filter
			if line:find("passwall2") then filter = true end
			if line:find("ubus") then filter = true end
			if line:find("dhcp") then filter = true end
			if line:find("server=") == 1 then filter = true end
			if line:find("port=") == 1 then filter = true end
			if line:find("conf%-dir=") == 1 then
				filter = true
				if TMP_DNSMASQ_PATH then
					local tmp_path = line:sub(1 + #"conf-dir=")
					sys.call(string.format("cp -r %s/* %s/ 2>/dev/null", tmp_path, TMP_DNSMASQ_PATH))
				end
			end
			if line:find("address=") == 1 or (line:find("server=") == 1 and line:find("/")) then filter = nil end
			if not filter then
				tinsert(conf_lines, line)
			end
		end
	else
		sys.call("logger -t passwall2 'ERROR: dnsmasq config " .. conf_file .. " not found after 5s wait! DNS hijacking will fail.'")
	end

	tinsert(conf_lines, "port=" .. LISTEN_PORT)
	--dhcp.leases to hostsMore actions
	local hosts = api.CACHE_PATH .. "/dhcp-hosts"
	sys.call("touch " .. hosts)
	tinsert(conf_lines, "addn-hosts=" .. hosts)
	if TMP_DNSMASQ_PATH then
		sys.call("rm -rf " .. TMP_DNSMASQ_PATH .. "/*passwall2*")
	end
	if var["return"] == "1" then
		return conf_lines
	end
	if #conf_lines > 0 then
		local DNSMASQ_CONF = var["DNSMASQ_CONF"]
		local conf_out = io.open(DNSMASQ_CONF, "a")
		conf_out:write(table.concat(conf_lines, "\n"))
		conf_out:write("\n")
		conf_out:close()
	end
end

function add_rule(var)
	local FLAG = var["FLAG"]
	local TMP_DNSMASQ_PATH = var["TMP_DNSMASQ_PATH"]
	local DNSMASQ_CONF_FILE = var["DNSMASQ_CONF_FILE"]
	local DEFAULT_DNS = var["DEFAULT_DNS"]
	local LOCAL_DNS = var["LOCAL_DNS"]
	local TUN_DNS = var["TUN_DNS"]
	local NFTFLAG = var["NFTFLAG"]
	local CACHE_PATH = api.CACHE_PATH
	local CACHE_FLAG = "dnsmasq_" .. FLAG
	local CACHE_DNS_PATH = CACHE_PATH .. "/" .. CACHE_FLAG
	local CACHE_TEXT_FILE = CACHE_DNS_PATH .. ".txt"

	local list1 = {}

	local function check_dns(domain, dns)
		if domain == "" or domain:find("#") then
			return false
		end
		if not dns then
			return
		end
		for k,v in ipairs(list1[domain].dns) do
			if dns == v then
				return true
			end
		end
		return false
	end

	local function check_ipset(domain, ipset)
		if domain == "" or domain:find("#") then
			return false
		end
		if not ipset then
			return
		end
		for k,v in ipairs(list1[domain].ipsets) do
			if ipset == v then
				return true
			end
		end
		return false
	end

	local function set_domain_dns(domain, dns)
		if domain == "" or domain:find("#") then
			return
		end
		if not dns then
			return
		end
		if not list1[domain] then
			list1[domain] = {
				dns = {},
				ipsets = {}
			}
		end
		for line in string.gmatch(dns, '[^' .. "," .. ']+') do
			if not check_dns(domain, line) then
				table.insert(list1[domain].dns, line)
			end
		end
	end

	local function set_domain_ipset(domain, ipset)
		if domain == "" or domain:find("#") then
			return
		end
		if not ipset then
			return
		end
		if not list1[domain] then
			list1[domain] = {
				dns = {},
				ipsets = {}
			}
		end
		for line in string.gmatch(ipset, '[^' .. "," .. ']+') do
			if not check_ipset(domain, line) then
				table.insert(list1[domain].ipsets, line)
			end
		end
	end

	local cache_text = ""
	local nodes_address_md5 = sys.exec("echo -n $(uci show %s | grep '\\.address') | md5sum" % c_config):gsub("%s+$", "")
	local new_text = TMP_DNSMASQ_PATH .. DNSMASQ_CONF_FILE .. DEFAULT_DNS .. LOCAL_DNS .. TUN_DNS .. nodes_address_md5 .. NFTFLAG
	if fs.access(CACHE_TEXT_FILE) then
		for line in io.lines(CACHE_TEXT_FILE) do
			cache_text = line
		end
	end

	if cache_text ~= new_text then
		api.remove(CACHE_DNS_PATH .. "*")
	end

	local dnsmasq_default_dns = TUN_DNS

	local setflag_4= (NFTFLAG == "1") and "4#inet#passwall2#" or ""
	local setflag_6= (NFTFLAG == "1") and "6#inet#passwall2#" or ""

	if not fs.access(CACHE_DNS_PATH) then
		fs.mkdir(CACHE_DNS_PATH)

		local fwd_dns

		-- Always use domestic DNS to resolve node domain names
		if true then
			fwd_dns = LOCAL_DNS
			api.uci_foreach_c("nodes", function(t)
				local function process_address(address)
					address = (address or ""):lower()
					if address == "engage.cloudflareclient.com" then return end
					if datatypes.hostname(address) then
						set_domain_dns(address, fwd_dns)
						set_domain_ipset(address, setflag_4 .. "psw2_vps," .. setflag_6 .. "psw2_vps6")
					end
				end
				process_address(t.address)
				process_address(t.download_address)
			end)
		end

		if list1 and next(list1) then
			local server_out = io.open(CACHE_DNS_PATH .. "/001-server.conf", "a")
			local ipset_out = io.open(CACHE_DNS_PATH .. "/ipset.conf", "a")
			local set_name = "ipset"
			if NFTFLAG == "1" then
				set_name = "nftset"
			end
			for key, value in pairs(list1) do
				if value.dns and #value.dns > 0 then
					for i, dns in ipairs(value.dns) do
						server_out:write(string.format("server=/.%s/%s", key, dns) .. "\n")
					end
				end
				if value.ipsets and #value.ipsets > 0 then
					local ipsets_str = ""
					for i, ipset in ipairs(value.ipsets) do
						ipsets_str = ipsets_str .. ipset .. ","
					end
					ipsets_str = ipsets_str:sub(1, #ipsets_str - 1)
					ipset_out:write(string.format("%s=/.%s/%s", set_name, key, ipsets_str) .. "\n")
				end
			end
			server_out:close()
			ipset_out:close()
		end

		local f_out = io.open(CACHE_TEXT_FILE, "a")
		f_out:write(new_text)
		f_out:close()
	end

	api.remove(TMP_DNSMASQ_PATH)
	fs.symlink(CACHE_DNS_PATH, TMP_DNSMASQ_PATH)

	if DNSMASQ_CONF_FILE ~= "nil" then
		local conf_lines = {}
		tinsert(conf_lines, string.format("conf-dir=%s", TMP_DNSMASQ_PATH))
		if dnsmasq_default_dns then
			for s in string.gmatch(dnsmasq_default_dns, '[^' .. "," .. ']+') do
				tinsert(conf_lines, string.format("server=%s", s))
			end
			tinsert(conf_lines, "all-servers")
			tinsert(conf_lines, "no-poll")
			tinsert(conf_lines, "no-resolv")

			if FLAG == "acl_default" then
				api.set_cache_var("DEFAULT_DNS", DEFAULT_DNS)
			end
		end
		if #conf_lines > 0 then
			local conf_out = io.open(DNSMASQ_CONF_FILE, "a")
			conf_out:write(table.concat(conf_lines, "\n"))
			conf_out:write("\n")
			conf_out:close()
		end
	end
end

_G.stretch = stretch
_G.begin = begin
_G.recover = recover
_G.release = release
_G.restart = restart
_G.logic_restart = logic_restart
_G.copy_instance = copy_instance
_G.add_rule = add_rule

if arg[1] then
	local func =_G[arg[1]]
	if func then
		local var = nil
		if arg[2] then
			var = jsonc.parse(arg[2])
		end
		if func(var or {}) == false then os.exit(1) end
	end
end
