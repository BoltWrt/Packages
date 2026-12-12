-- Stop only processes launched for this client's runtime. argv text is data;
-- a caller mentioning a runtime path is not a managed process.
local nixio = require "nixio"
local fs = require "nixio.fs"
local runtime, app = assert(arg[1]), assert(arg[2])
local function identity(path)
	local s = fs.stat(path)
	return s and tostring(s.dev) .. ":" .. tostring(s.ino)
end
local function state(pid)
	local raw = fs.readfile("/proc/" .. pid .. "/stat")
	if not raw then return end
	local fields = {}
	for v in assert(raw:match("^%d+ %(.*%) (.*)$")):gmatch("%S+") do fields[#fields + 1] = v end
	if fields[1] == "Z" then return end
	return {pid=pid, ppid=tonumber(fields[2]), start=fields[20], phase=fields[1]}
end
local function process(pid)
	local row = state(pid)
	if not row then return end
	local cmd = fs.readfile("/proc/" .. pid .. "/cmdline")
	if not cmd and state(pid) then error("cannot read argv for PID " .. pid) end
	if not cmd or #cmd == 0 then return end
	row.argv = {}
	for a in cmd:gmatch("([^%z]*)%z") do row.argv[#row.argv + 1] = a end
	row.exe = identity("/proc/" .. pid .. "/exe")
	-- An enumerated process can exit normally between stat and exe.
	if row.exe or state(pid) then return row end
end
local function inside(path)
	return path and path:sub(1, #runtime + 1) == runtime .. "/"
		and not (path .. "/"):find("/%.%./") and not (path .. "/"):find("/%./")
end
local specs = {
	{arg[3], "-c", "run", "sing-box"}, {arg[4], "-c", "run", "xray"},
	{arg[5], "-c", nil, "sslocal"}, {arg[6], "-c", nil, "ssr-local"},
	{arg[7], "-f", nil, "haproxy"}, {arg[8], "-C", nil, "dnsmasq"},
	{arg[9], "-C", nil, "chinadns-ng"}
}
for _, spec in ipairs(specs) do spec.id = spec[1] and identity(spec[1]) end
local shell, lua = identity("/bin/sh"), identity("/usr/bin/lua")
local jail = identity("/sbin/ujail") or identity("/usr/sbin/ujail")
local scripts = {[app .. "/monitor.sh"]=true, [app .. "/socks_auto_switch.sh"]=true,
	[app .. "/lease2hosts.sh"]=true}
local controls = {[app .. "/app.sh"]=true, [app .. "/subscribe.lua"]=true,
	[app .. "/rule_update.lua"]=true, [app .. "/tasks.sh"]=true,
	[app .. "/server_app.lua"]=true}
local function shellscript(row)
	local a, name = row.argv, (row.argv[1] or ""):match("[^/]+$")
	if name == "sh" or name == "ash" then return a[2] end
	if name == "busybox" and (a[2] == "sh" or a[2] == "ash") then return a[3] end
end
local function script(row)
	if row.exe == shell then return shellscript(row)
	elseif row.exe == lua then return row.argv[2] end
end
local function control(row)
	local path = script(row)
	return (jail and row.exe == jail) or (path and (controls[path]
		or path == "/etc/rc.common" or path:sub(1, 12) == "/etc/init.d/"))
end
local function config(row, spec)
	if spec[3] and row.argv[2] ~= spec[3] then return false end
	for i = 2, #row.argv - 1 do
		if row.argv[i] == spec[2] and inside(row.argv[i + 1]) then return true end
	end
	return false
end
local function owned(row)
	if scripts[shellscript(row)] then
		if row.exe == shell then return true end
		if not row.exe then error("cannot establish managed shell identity for PID " .. row.pid) end
	end
	for _, spec in ipairs(specs) do
		if config(row, spec) then
			if spec.id and row.exe == spec.id then return true end
			local alias = runtime .. "/bin/" .. spec[4]
			local path = row.argv[1] or ""
			local launched = path == spec[1] or path == alias
				or (spec[4] == "dnsmasq" and path:sub(1, #alias + 1) == alias .. "_")
			-- Atomic core replacement changes the current file inode, while a
			-- running generation retains its old executable and launch path.
			if launched and row.exe then return true end
			if launched then
				error("cannot establish managed executable identity for PID " .. row.pid)
			end
		end
	end
	if row.argv[1] and row.argv[1]:sub(1, #runtime + 5) == runtime .. "/bin/" then
		error("unrecognized runtime executable for PID " .. row.pid)
	end
	return false
end
local function run()
	local rows, children = {}, {}
	for entry in assert(fs.dir("/proc")) do
		local pid = tonumber(entry)
		local row = pid and process(pid)
		if row then
			rows[pid] = row
			children[row.ppid] = children[row.ppid] or {}
			children[row.ppid][pid] = true
		end
	end
	local protected, pid = {}, nixio.getpid()
	assert(rows[pid], "cleanup process identity unavailable")
	while pid and pid > 0 and not protected[pid] do
		protected[pid] = true
		pid = rows[pid] and rows[pid].ppid
	end
	local failed, done = false, {}
	local function fail(row, reason)
		io.stderr:write("PassWall2 process cleanup: PID " .. row.pid .. " " .. reason .. "\n")
		failed = true
		return false
	end
	local function stop(pid)
		if protected[pid] or control(rows[pid]) then return true end
		if done[pid] ~= nil then return done[pid] end
		local row, complete = rows[pid], true
		local current = process(pid)
		if current and current.start == row.start then
			if control(current) then done[pid] = true; return true end
			if not row.exe or current.exe ~= row.exe then
				done[pid] = fail(row, "executable identity changed or unavailable"); return false
			end
			local already_stopped = current.phase == "T" or current.phase == "t"
			-- Otherwise killing a sleep wakes its script, which can fork another
			-- child before cleanup reaches the parent (and leak its lock FD).
			if not already_stopped and not nixio.kill(pid, nixio.const.SIGSTOP) then
				local alive = state(pid)
				if alive and alive.start == row.start then done[pid] = fail(row, "cannot quiesce owned process"); return false end
			end
			for i = 1, 50 do
				current = state(pid)
				if not current or current.start ~= row.start or current.phase == "T" or current.phase == "t" then break end
				nixio.nanosleep(0, 20000000)
			end
			if current and current.start == row.start then
				if current.phase ~= "T" and current.phase ~= "t" then
					done[pid] = fail(row, "owned process did not quiesce"); return false
				end
				current = process(pid)
				if current and current.start == row.start and control(current) then
					local resume = state(pid)
					if not already_stopped and resume and resume.start == row.start and not nixio.kill(pid, nixio.const.SIGCONT) then
						done[pid] = fail(row, "cannot resume control process"); return false
					end
					done[pid] = true; return true
				end
				if current and current.start == row.start and current.exe ~= row.exe then
					local resume = state(pid)
					if not already_stopped and resume and resume.start == row.start then nixio.kill(pid, nixio.const.SIGCONT) end
					done[pid] = fail(row, "executable changed during quiescence"); return false
				end
				-- The parent is now stable. Capture children born since the first
				-- snapshot too, and quiesce each before inspecting its descendants.
				for entry in assert(fs.dir("/proc")) do
					local child = tonumber(entry)
					local observed = current and current.start == row.start and child and state(child)
					if observed and observed.ppid == pid and tonumber(observed.start) >= tonumber(row.start) then
						local captured = process(child)
						if captured then
							rows[child] = captured
							children[pid] = children[pid] or {}; children[pid][child] = true
						end
					end
				end
			end
		end
		for child in pairs(children[pid] or {}) do
			-- A reused parent PID must not acquire an older process's children.
			if tonumber(rows[child].start) >= tonumber(row.start) and not stop(child) then complete = false end
		end
		-- Keep an owned parent available for a later retry if its child survives.
		if not complete then done[pid] = false; return false end
		current = state(pid)
		if not current or current.start ~= row.start then done[pid] = true; return true end
		if not row.exe or identity("/proc/" .. pid .. "/exe") ~= row.exe then
			done[pid] = fail(row, "executable identity changed or unavailable"); return false
		end
		if current.ppid ~= row.ppid and current.ppid ~= 1 then
			done[pid] = fail(row, "parent identity changed"); return false
		end
		local killed = nixio.kill(pid, 9)
		for i = 1, 50 do
			current = state(pid)
			if not current or current.start ~= row.start then done[pid] = true; return true end
			if not killed then break end
			nixio.nanosleep(0, 20000000)
		end
		done[pid] = fail(row, "still alive after cleanup signal"); return false
	end
	local roots = {}
	for pid, row in pairs(rows) do if not protected[pid] and not control(row) and owned(row) then roots[#roots + 1] = pid end end
	for _, pid in ipairs(roots) do stop(pid) end
	return not failed
end
local ok, result = pcall(run)
if not ok then io.stderr:write("PassWall2 process cleanup: " .. tostring(result) .. "\n") end
os.exit(ok and result and 0 or 1)
