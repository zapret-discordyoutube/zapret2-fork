-- run on Windows: winws2 --interpreter --lua-init=@nfq2/winnative/tests/lua/posix_modules.lua
-- the luaposix modules over the windows posix layer (compat.c): glob, stat, unistd, pipe, waitpid, kill. prints RESULT ok=N fails=0
io.stdout:setvbuf("no")
print("step: begin")
local glob = require "posix.glob"
local stat = require "posix.sys.stat"
local unistd = require "posix.unistd"
local wait = require "posix.sys.wait"
local signal = require "posix.signal"
local ok, fails = 0, 0
local function check(cond, what) if cond then ok = ok + 1 else fails = fails + 1; print("FAIL: " .. what) end end

print("step: 1.") -- glob, as in the author's example (windows temp dir)
local tmpdir = "C:/winws2-test/tmp_glob_" .. tostring(unistd.getpid())
check(stat.mkdir(tmpdir, 493) == 0, "mkdir tmpdir")
check(stat.mkdir(tmpdir .. "/subdir", 493) == 0, "mkdir subdir")
for _, name in ipairs({ "a.lua", "b.lua", "readme.txt", "subdir/c.lua" }) do
	local f = assert(io.open(tmpdir .. "/" .. name, "w")); f:write("test\n"); f:close()
end
local r1 = glob.glob(tmpdir .. "/*.lua", 0)
check(type(r1) == "table" and #r1 == 2, "glob *.lua gives 2 files")
local r2 = glob.glob(tmpdir .. "/*", glob.GLOB_MARK)
local found_dir = false
for _, e in ipairs(r2 or {}) do if e:match("/subdir/$") then found_dir = true end end
check(found_dir, "GLOB_MARK marks the directory")
local r3, err3 = glob.glob(tmpdir .. "/*.nonexistent", 0)
check(r3 == nil, "GLOB_NOMATCH gives nil (err=" .. tostring(err3) .. ")")

print("step: 2.") -- stat
local st = stat.stat(tmpdir .. "/a.lua")
check(st and st.st_size == 5 and stat.S_ISREG(st.st_mode) ~= 0, "stat of a file")
local sd = stat.stat(tmpdir .. "/subdir")
check(sd and stat.S_ISDIR(sd.st_mode) ~= 0, "stat of a directory")

print("step: 3.") -- unistd basics, cleanup
check(unistd.getpid() > 0, "getpid")
for _, name in ipairs({ "a.lua", "b.lua", "readme.txt", "subdir/c.lua" }) do os.remove(tmpdir .. "/" .. name) end
check(unistd.rmdir(tmpdir .. "/subdir") == 0 and unistd.rmdir(tmpdir) == 0, "rmdir")

print("step: 4.") -- pipe
local rfd, wfd = unistd.pipe()
check(rfd and wfd, "pipe")
if rfd then
	unistd.write(wfd, "hello")
	check(unistd.read(rfd, 5) == "hello", "read back through the pipe")
	unistd.close(rfd); unistd.close(wfd)
end

print("step: 5.") -- start processes, wait for them, kill one (the blockcheck use case)
local function start(cmd)
	local h = io.popen('powershell -NoProfile -Command "$p = Start-Process -PassThru -WindowStyle Hidden ' .. cmd .. '; $p.Id"')
	local pid = tonumber(h:read("*l")); h:close(); return pid
end
local quick = start("cmd -ArgumentList '/c','exit 7'")
local pid, how, code = wait.wait(quick)
check(pid == quick and how == "exited" and code == 7, "wait for a process: exited 7 (got " .. tostring(how) .. " " .. tostring(code) .. ")")
local slow = start("ping -ArgumentList '-n','30','127.0.0.1'")
local p0 = wait.wait(slow, wait.WNOHANG)
check(p0 == 0, "WNOHANG on a running process gives 0")
check(signal.kill(slow, 0) == 0, "kill 0 = process exists")
check(signal.kill(slow, signal.SIGTERM) == 0, "kill SIGTERM")
local _, how2, sig2 = wait.wait(slow)
check(how2 == "killed" and sig2 == signal.SIGTERM, "killed process reports the signal (got " .. tostring(how2) .. " " .. tostring(sig2) .. ")")

print(string.format("RESULT ok=%d fails=%d", ok, fails))
