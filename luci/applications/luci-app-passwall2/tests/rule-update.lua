-- Execute the complete shipped updater. Router API, downloads, filesystem and
-- service commands are controlled fixtures; this is not a network/guest test.
local source_path = assert(arg[1])
local input = assert(io.open(source_path, "rb"))
local source = input:read("*a"):gsub("^#![^\n]*\n", "")
input:close()
local function field(number, value)
    assert(#value < 128)
    return string.char(number * 8 + 2, #value) .. value
end
local function geofile(kind, label)
    local rule = kind == "geoip" and (field(1, "\192\000\002\000") .. "\016\024")
        or ("\008\002" .. field(2, label .. ".invalid"))
    return field(1, field(1, label) .. field(2, rule))
end
local function quote(value) return "'" .. value:gsub("'", "'\\''") .. "'" end

local function run(case)
    local files, original, logs, calls, removed, changes = {}, {}, {}, {}, {}, {}
    local asset = "/fixture/assets/"
    for _, kind in ipairs({"geoip", "geosite"}) do
        original[kind] = geofile(kind, "old")
        files[asset .. kind .. ".dat"] = original[kind]
        calls[kind] = {sha=0, data=0}
    end
    local closed, saves, moves, restarts, exit_code = false, 0, 0, 0, 0
    local exit_token = {}
    local lock = {lock=function() return true end, write=function() end, seek=function() end,
        close=function() closed=true end}
    local function open(path)
        local data = files[path]
        if data == nil then return nil end
        local offset = 0
        return {
            seek=function(_, whence, position)
                offset = (whence == "end" and #data or 0) + (position or 0)
                return offset
            end,
            read=function(_, length)
                if offset >= #data then return nil end
                local finish = length == "*l" and ((data:find("\n", offset+1, true) or (#data+1))-1)
                    or math.min(#data, offset + length)
                local value = data:sub(offset+1, finish)
                offset = finish + (length == "*l" and 1 or 0)
                return value
            end,
            close=function() return true end,
        }
    end
    local api = {LOCK_PREFIX="/fixture/lock", c_config="passwall2", util={shellquote=quote},
        uci={revert=function() end},
        uci_get_c=function(_, option)
            if option == "v2ray_location_asset" then return asset end
            if option == "geoip_url" then return "https://rules.invalid/geoip.dat" end
            if option == "geosite_url" then return "https://rules.invalid/geosite.dat" end
            if option == "geoip_update" or option == "geosite_update" then return case.disabled and "0" or "1" end
        end,
        uci_set_c=function(_, option, value) changes[option]=value end,
        uci_save_c=function() saves=saves+1 end,
        nixio={open=function() return lock end, open_flags=function() return 0 end},
        i18n={translate=function(value) return value end, translatef=string.format},
        log=function(level, message) logs[#logs+1]={level, message} end,
        fs={access=function(path) return files[path] ~= nil end,
            stat=function(path, key) assert(key=="size"); return files[path] and #files[path] or nil end},
    }
    api.curl_auto = function(url, _, arguments)
        local kind = assert(url:match("/(geo%a+)%.dat"))
        local mode = case[kind] or "success"
        local path = assert(arguments[#arguments]:match("^%-o '(.*)'$"))
        if mode == "exception" then error("controlled downloader exception") end
        if url:match("%.sha256sum$") then
            calls[kind].sha = calls[kind].sha + 1
            if mode == "latest" or mode == "bad-sha-info" or mode == "sha-mismatch" then
                files[path] = mode == "bad-sha-info" and "invalid checksum\n" or (string.rep("0", 64) .. "  " .. kind .. ".dat\n")
                return 0, "200"
            end
            return 0, "404"
        end
        calls[kind].data = calls[kind].data + 1
        if mode == "download-failure" then return 60, "000" end
        files[path] = mode == "empty" and "" or mode == "invalid-format" and "invalid geo data"
            or mode == "same" and original[kind] or geofile(kind, "new")
        return 0, "Content-Length: " .. #files[path] .. "\r\n200"
    end
    api.verify_sha256 = function(path)
        local kind = assert(path:match("/(geo%a+)%.dat$"))
        return case[kind] == "latest" and path == asset .. kind .. ".dat"
    end
    api.sys = {call=function(command)
        local first, second = command:match("^cmp %-s (%S+) (%S+)$")
        if first then return files[first] == files[second] and 0 or 1 end
        first, second = command:match("&& mv %-f (%S+) (%S+)$")
        if first then
            assert(files[first], "moving an absent fixture")
            if second:sub(-1) == "/" then second=second .. first:match("([^/]+)$") end
            files[second], files[first] = files[first], nil
            moves = moves + 1
            return 0
        end
        assert(command:match("^/etc/init.d/passwall2 restart"), command)
        restarts = restarts + 1
        return 0
    end}
    local selection = case.selection
    if selection == nil then selection="geoip,geosite" elseif selection == false then selection=nil end
    local env = setmetatable({arg={"update", selection},
        require=function(name) assert(name=="luci.passwall2.api"); return api end,
        io={open=open},
        os=setmetatable({remove=function(path) removed[path]=true; files[path]=nil end,
            exit=function(code) exit_code=code; error(exit_token, 0) end}, {__index=os}),
    }, {__index=_G})
    local ok, error_value = pcall(setfenv(assert(loadstring(source, "@" .. source_path)), env))
    assert(ok or error_value == exit_token, tostring(error_value))
    assert(closed, "update lock was not released")
    local success_summary, failure_summary = 0, 0
    for _, entry in ipairs(logs) do
        if entry[1] == 0 and entry[2] == "The rules have been updated..." then success_summary=success_summary+1 end
        if entry[1] == 0 and entry[2] == "Rule Update: Update failed" then failure_summary=failure_summary+1 end
    end
    if case.failed then
        assert(exit_code == 1, "failed rule group returned success")
        assert(failure_summary == 1 and success_summary == 0, "failed rule group produced a successful completion summary")
    else
        assert(exit_code == 0 and failure_summary == 0, "successful/no-change update reported failure")
        assert(success_summary == (case.disabled and 0 or 1), "successful/no-change summary changed")
    end
    local changed_groups = 0
    for _, kind in ipairs({"geoip", "geosite"}) do
        local selected = not case.disabled and selection and selection:find(kind, 1, true)
        if selected then
            assert(removed["/tmp/" .. kind .. ".dat"] and removed["/tmp/" .. kind .. ".dat.sha256sum"], "temporary files were not cleaned")
            local mode = case[kind] or "success"
            if mode == "success" then
                assert(files[asset .. kind .. ".dat"] == geofile(kind, "new"), "successful group was not applied")
                changed_groups=changed_groups+1
            else
                assert(files[asset .. kind .. ".dat"] == original[kind], "failed/unchanged group replaced valid rules")
            end
            if mode == "latest" then assert(calls[kind].data == 0, "already-current rules were downloaded") end
            if mode == "empty" then assert(calls[kind].data == 2, "empty download retry changed") end
        else
            assert(calls[kind].sha == 0 and calls[kind].data == 0, "unselected group was fetched")
            assert(files[asset .. kind .. ".dat"] == original[kind])
        end
    end
    assert(restarts == (changed_groups > 0 and 1 or 0), "successful changes did not retain restart behavior")
    assert((changes.flush_set == "1") == (changed_groups > 0))
    assert(saves == (case.disabled and 0 or 1))
    assert(moves == 2 * changed_groups, "unexpected rule replacement")
end

local cases = {
    {label="geoip-download-failure", selection="geoip", geoip="download-failure", failed=true},
    {label="geosite-download-failure", selection="geosite", geosite="download-failure", failed=true},
    {label="first-failed-second-applied", geoip="download-failure", geosite="success", failed=true},
    {label="first-applied-second-failed", geoip="success", geosite="download-failure", failed=true},
    {label="exception-does-not-hide-later-success", geoip="exception", geosite="success", failed=true},
    {label="invalid-sha-information", selection="geoip", geoip="bad-sha-info", failed=true},
    {label="sha-mismatch", selection="geoip", geoip="sha-mismatch", failed=true},
    {label="invalid-format", selection="geosite", geosite="invalid-format", failed=true},
    {label="empty-download-retried", selection="geoip", geoip="empty", failed=true},
    {label="both-updated", geoip="success", geosite="success"},
    {label="already-latest", geoip="latest", geosite="latest"},
    {label="same-content", geoip="same", geosite="same"},
    {label="unselected-failure-not-fetched", selection="geoip", geoip="success", geosite="download-failure"},
    {label="updates-disabled", selection=false, disabled=true, geoip="download-failure", geosite="download-failure"},
}
local failures = 0
for _, case in ipairs(cases) do
    local ok, message = pcall(run, case)
    if ok then print("PASS shipped rule updater: " .. case.label)
    else failures=failures+1; print("FAIL shipped rule updater: " .. case.label .. ": " .. tostring(message)) end
end
assert(failures == 0, failures .. " rule-update regression cases failed")
