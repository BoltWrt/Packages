-- Bounded, session-owned backup uploads. No archive-controlled path is extracted.
local M = { MAX_UPLOAD = 10 * 1024 * 1024, CHUNK = 64 * 1024, MAX_DATA = 20 * 1024 * 1024 }
local runtime_options = { "dnsmasq_servers", "dnsmasq_dns_redirect", "dnsmasq_noresolv", "dnsmasq_resolvfile", "dnsmasq_runtime_resolvfile", "dnsmasq_restart_pending" }
local names = { "etc/config/passwall2", "etc/config/passwall2_server", "usr/share/passwall2/domains_excluded" }
local allowed, parents = {}, { etc=true, ["etc/config"]=true, usr=true, ["usr/share"]=true, ["usr/share/passwall2"]=true }
for _, name in ipairs(names) do allowed[name] = true end
local function integer(v, min, max)
	v = tonumber(v)
	return v and v == math.floor(v) and v >= min and v <= max and v or nil
end
local function check(value, message) if not value then error(message, 0) end return value end
local function text(value) return value:match("^[^%z]*") end
local function octal(value)
	value = value:gsub("[%z ]+$", ""):gsub("^ +", "")
	return value:match("^[0-7]+$") and tonumber(value, 8) or nil
end

function M.new(d)
	local fs, q = d.fs, d.quote
	local base, root = d.base or "/tmp/passwall2-backups", d.root or ""
	local function write(path, data)
		check(fs.writefile(path, data) == #data, "Unable to write backup transaction")
		check(fs.chmod(path, 600), "Unable to protect backup transaction")
	end
	local function cleanup(dir) d.call("rm -rf -- " .. q(dir)) end
	local function directory(path)
		local st = fs.lstat(path)
		if not st then check(fs.mkdir(path, 700), "Unable to create backup directory"); st = fs.lstat(path) end
		check(st and st.type == "dir" and (not d.uid or st.uid == d.uid) and fs.chmod(path, 700), "Unsafe backup directory")
	end
	local function fresh()
		directory(base)
		local allocation = check(d.lock(base .. "/allocation.lock"), "Backup allocation is busy")
		local ok, path, id = pcall(function()
			local active = 0
			for name in fs.dir(base) do
				if #name == 32 and name:match("^[a-f0-9]+$") then
					local path = base .. "/" .. name
					local st = fs.lstat(path)
					local meta = d.parse(fs.readfile(path .. "/meta") or "")
					local age = os.time() - (type(meta) == "table" and tonumber(meta.created) or st and st.mtime or os.time())
					local lock = age > 600 and d.lock(path .. "/lock")
					if lock then cleanup(path); lock:close() else active = active + 1 end
				end
			end
			check(active < 2, "Too many unfinished backups; wait for old uploads to expire")
			for _ = 1, 8 do
				local id = d.random()
				check(type(id) == "string" and id:match("^[a-f0-9]+$") and #id == 32, "Unable to create upload ID")
				local path = base .. "/" .. id
				if fs.mkdir(path, 700) then return path, id end
			end
			error("Unable to create backup transaction", 0)
		end)
		allocation:close()
		if not ok then error(path, 0) end
		return path, id
	end
	local function locked(path, action)
		local lock = check(d.lock(path), "Backup transaction is busy")
		local ok, value = pcall(action)
		lock:close()
		if not ok then error(value, 0) end
		return value
	end
	local function read_archive(dir)
		-- Shells use 512/1024-byte blocks: cap output at 24/48 MiB, then require 24 MiB.
		check(d.call("(umask 077; ulimit -c 0; ulimit -f 49152; gzip -dc " .. q(dir .. "/upload.gz") .. " > " .. q(dir .. "/archive.tar") .. ") 2>/dev/null") == 0,
			"Invalid or oversized compressed backup")
		local size = check(fs.stat(dir .. "/archive.tar", "size"), "Missing backup archive")
		check(size <= 24 * 1024 * 1024, "Expanded backup is too large")
		local file = check(io.open(dir .. "/archive.tar", "rb"), "Unable to read backup archive")
		local ok, result = pcall(function()
			local found, seen, total = {}, {}, 0
			while true do
				local header = file:read(512)
				check(header and #header == 512, "Truncated backup archive")
				if header == string.rep("\0", 512) then
					check(file:read(512) == header, "Missing backup archive terminator")
					while true do
						local tail = file:read(65536)
						if not tail then break end
						check(not tail:find("[^%z]"), "Unexpected trailing backup data")
					end
					break
				end
				local sum = 0
				for i = 1, 512 do sum = sum + ((i >= 149 and i <= 156) and 32 or header:byte(i)) end
				check(octal(header:sub(149,156)) == sum, "Invalid backup header checksum")
				local name, prefix = text(header:sub(1,100)), text(header:sub(346,500))
				if prefix ~= "" then name = prefix .. "/" .. name end
				-- Historical GNU/BusyBox backups use these short relative names.
				check(name:sub(1,1) ~= "/" and not name:find("\\",1,true), "Unsafe backup path")
				if name:sub(1,2) == "./" then name = name:sub(3) end
				local kind = header:sub(157,157)
				local length = check(octal(header:sub(125,136)), "Invalid backup entry size")
				if kind == "5" then name = name:gsub("/$", "") end
				check(not seen[name], "Duplicate backup entry")
				seen[name] = true
				if kind == "5" then
					check(parents[name] and length == 0, "Unexpected backup directory")
				else
					check((kind == "0" or kind == "\0") and allowed[name], "Unsupported backup entry")
					total = total + length
					check(total <= M.MAX_DATA, "Backup contents are too large")
					local output = dir .. "/entry-" .. #found
					local out = check(io.open(output, "wb"), "Unable to stage backup entry")
					local remaining, saved = length, true
					while remaining > 0 do
						local bytes = file:read(math.min(remaining, 65536))
						if not bytes or #bytes == 0 then saved = false; break end
						if not out:write(bytes) then saved = false; break end
						remaining = remaining - #bytes
					end
					local closed = out:close()
					check(saved and closed and remaining == 0 and fs.chmod(output, 600), "Unable to stage complete backup entry")
					found[#found+1] = { name=name, path=output, size=length }
				end
				local padding = (512 - length % 512) % 512
				if padding > 0 then check(#(file:read(padding) or "") == padding, "Truncated backup padding") end
			end
			check(seen["etc/config/passwall2"], "Backup has no client configuration")
			return found
		end)
		file:close()
		if not ok then error(result, 0) end
		return result
	end
	local function apply(dir, id)
		return locked(base .. "/apply.lock", function()
			local entries = read_archive(dir)
			directory(dir .. "/config"); directory(dir .. "/saved")
			for _, entry in ipairs(entries) do
				local config = entry.name:match("^etc/config/(.+)$")
				if config then check(fs.copy(entry.path, dir .. "/config/" .. config), "Unable to prepare configuration check") end
			end
			local cursor = check(d.cursor(dir .. "/config", dir .. "/saved"), "Unable to validate configuration")
			for _, entry in ipairs(entries) do
				local config = entry.name:match("^etc/config/(.+)$")
				if config then
					local valid = cursor:load(config)
					local sections = 0
					if valid then cursor:foreach(config, nil, function() sections = sections + 1 end) end
					check(valid and sections > 0, "Invalid UCI configuration in backup")
					if config == "passwall2" then
						-- These keys describe the source router's running DNS transaction,
						-- not portable configuration or this router's recovery ownership.
						local changed = false
						cursor:foreach(config, "global", function(section)
							for _, option in ipairs(runtime_options) do
								if cursor:get(config, section[".name"], option) ~= nil then
									check(cursor:delete(config, section[".name"], option), "Unable to sanitize DNS runtime state")
									changed = true
								end
							end
						end)
						if changed then
							check(cursor:commit(config) and fs.copy(dir .. "/config/" .. config, entry.path), "Unable to stage portable configuration")
							entry.size = check(fs.stat(entry.path,"size"), "Missing portable configuration")
						end
					end
					cursor:unload(config)
				end
			end
			local staged, installed, stopped, resume_client = {}, {}, false, false
			local ok, err = pcall(function()
				for _, entry in ipairs(entries) do
					local target = root .. "/" .. entry.name
					local parent = target:match("^(.+)/[^/]+$")
					local path = ""
					for part in parent:gmatch("[^/]+") do
						path = path .. "/" .. part
						check(fs.lstat(path, "type") == "dir", "Unsafe configuration directory")
					end
					local kind = fs.lstat(target, "type")
					check(not kind or kind == "reg", "Unsafe existing configuration file")
					entry.target, entry.stage, entry.old = target, target .. ".restore-" .. id, target .. ".original-" .. id
					check(not fs.lstat(entry.stage) and not fs.lstat(entry.old), "Configuration transaction already exists")
					staged[#staged+1] = entry
					write(entry.stage, "")
					check(fs.copy(entry.path, entry.stage) and fs.stat(entry.stage,"size") == entry.size and fs.chmod(entry.stage,600), "Unable to stage configuration replacement")
				end
				-- Release the current router's DNS ownership while its configuration
				-- still exists. A failed stop never installs uploaded configuration.
				if d.stop then
					local success, previous_intent = d.stop()
					check(success, "Unable to stop the current client service")
					resume_client = previous_intent == true
				end
				stopped = true
				for _, entry in ipairs(staged) do
					local kind = fs.lstat(entry.target,"type")
					check(not kind or kind == "reg", "Unsafe configuration after service stop")
					entry.existed = kind == "reg"
					if entry.existed then
						write(entry.old, "")
						check(fs.copy(entry.target,entry.old) and fs.stat(entry.old,"size") == fs.stat(entry.target,"size") and fs.chmod(entry.old,600), "Unable to preserve original configuration")
					end
				end
				for _, entry in ipairs(staged) do
					check(fs.rename(entry.stage,entry.target), "Unable to replace configuration")
					installed[#installed+1] = entry
				end
			end)
			if not ok then
				local recovered = true
				for i = #installed, 1, -1 do
					local entry = installed[i]
					if entry.existed then
						if not fs.rename(entry.old,entry.target) then recovered = false end
					elseif not fs.unlink(entry.target) then recovered = false end
				end
				for _, entry in ipairs(staged) do
					fs.unlink(entry.stage)
					if recovered then fs.unlink(entry.old) end
				end
				check(recovered, "Restore failed and rollback needs manual recovery; original .original files were retained and the client remains stopped")
				if stopped and d.resume then
					local resumed, success = pcall(d.resume)
					check(resumed and success, "Original configuration retained, but the previous client service could not be resumed")
				end
				error(err, 0)
			end
			for _, entry in ipairs(staged) do fs.unlink(entry.old) end
			return resume_client
		end)
	end
	local object = {}
	function object.receive(request, owner)
		check(type(owner) == "string" and #owner > 0, "Missing authenticated upload owner")
		local index = check(integer(request.chunk_index,0,159), "Invalid chunk index")
		local count = check(integer(request.total_chunks,1,160), "Invalid chunk count")
		local size = check(integer(request.total_size,1,M.MAX_UPLOAD), "Invalid backup size")
		check(count == math.ceil(size/M.CHUNK) and index < count, "Inconsistent upload size")
		local encoded = request.chunk
		check(type(encoded) == "string" and #encoded <= 4 * math.ceil(M.CHUNK/3) and #encoded % 4 == 0 and encoded:match("^[A-Za-z0-9+/]*=?=?$"), "Invalid encoded chunk")
		local bytes = check(d.decode(encoded), "Invalid encoded chunk")
		check(d.encode(bytes) == encoded and #bytes == math.min(M.CHUNK,size-index*M.CHUNK), "Invalid chunk size")
		local dir, id
		if request.upload_id == nil or request.upload_id == "" then
			check(index == 0, "Upload must start with the first chunk")
			dir, id = fresh()
			write(dir .. "/meta", d.stringify({owner=owner,count=count,size=size,next=0,created=os.time()}))
		else
			id = request.upload_id
			check(type(id) == "string" and #id == 32 and id:match("^[a-f0-9]+$"), "Invalid upload ID")
			dir = base .. "/" .. id
			check(fs.lstat(dir,"type") == "dir", "Unknown upload ID")
		end
		return locked(dir .. "/lock", function()
			local meta = check(d.parse(fs.readfile(dir .. "/meta") or ""), "Invalid upload transaction")
			check(meta.owner == owner, "Upload belongs to another session")
			check(os.time() - meta.created <= 600, "Upload expired; start again")
			check(meta.count == count and meta.size == size and meta.next == index, "Unexpected upload chunk")
			local ok, result = pcall(function()
				local file = check(io.open(dir .. "/upload.gz", index == 0 and "wb" or "ab"), "Unable to open upload")
				local saved = file:write(bytes)
				local closed = file:close()
				check(saved and closed and fs.stat(dir .. "/upload.gz","size") == math.min((index+1)*M.CHUNK,size) and fs.chmod(dir .. "/upload.gz",600), "Unable to save complete upload chunk")
				meta.next = index + 1
				write(dir .. "/meta", d.stringify(meta))
				if meta.next == count then
					local resume_client = apply(dir,id)
					return {status="success",complete=true,upload_id=id,resume_client=resume_client}
				end
				return {status="success",complete=false,upload_id=id,next_chunk=meta.next}
			end)
			if not ok or (result and result.complete) then cleanup(dir) end
			if not ok then error(result,0) end
			return result
		end)
	end
	function object.create()
		local dir = fresh()
		local ok, result = pcall(function()
			local arguments, total = {}, 0
			for _, name in ipairs(names) do
				local path = root .. "/" .. name
				local st = fs.lstat(path)
				check(st and st.type == "reg", "Missing or unsafe backup source")
				total = total + st.size
				check(total <= M.MAX_DATA, "Backup contents are too large")
				arguments[#arguments+1] = q(name)
			end
			local path = dir .. "/backup.tar.gz"
			check(d.call("umask 077; tar -czf " .. q(path) .. " -C " .. q(root ~= "" and root or "/") .. " " .. table.concat(arguments," ")) == 0,
				"Unable to create complete backup")
			check((fs.stat(path,"size") or 0) > 0 and fs.stat(path,"size") <= M.MAX_UPLOAD, "Backup archive is too large")
			return {path=path,cleanup=function() cleanup(dir) end}
		end)
		if not ok then cleanup(dir); error(result,0) end
		return result
	end
	return object
end

function M.default()
	local nixio, fs = require "nixio", require "nixio.fs"
	local call, resume_client = require("luci.sys").call, false
	return M.new({fs=fs, uid=nixio.getuid(), quote=require("luci.util").shellquote, call=call,
		stop=function()
			local mode = (fs.readfile("/var/lock/passwall2.request") or ""):match("^[^\n]*\n([^\n]*)")
			resume_client = mode ~= "stop" and (mode == "start" or mode == "restart" or fs.stat("/tmp/etc/passwall2","type") == "dir")
			return call("/etc/init.d/passwall2 stop >/dev/null 2>&1") == 0, resume_client
		end,
		resume=function()
			return not resume_client or call("/etc/init.d/passwall2 start >/dev/null 2>&1") == 0
		end,
		cursor=require("uci").cursor, parse=require("luci.jsonc").parse, stringify=require("luci.jsonc").stringify,
		decode=nixio.bin.b64decode, encode=nixio.bin.b64encode,
		random=function()
			local file = assert(io.open("/dev/urandom","rb")); local bytes = file:read(16); file:close()
			return bytes and (bytes:gsub(".",function(c) return string.format("%02x",c:byte()) end))
		end,
		lock=function(path)
			local file = nixio.open(path,"w",600)
			if file and file:lock("tlock") then return file end
			if file then file:close() end
		end})
end
return M
