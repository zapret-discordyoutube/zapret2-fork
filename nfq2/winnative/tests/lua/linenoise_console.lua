-- interactive, in a real console window: winws2 --interpreter --lua-init=@nfq2/winnative/tests/lua/linenoise_console.lua
-- type "sta" + Tab, arrows, Backspace, cyrillic; every line goes to C:/winws2-test/fx/ln_result.txt
local ln = require "linenoise"
local out = assert(io.open("C:/winws2-test/fx/ln_result.txt", "w"))
ln.historysetmaxlen(50)
ln.setcompletion(function(c, str)
	for _, cmd in ipairs({ "help", "status", "reload", "exit", "quit" }) do
		if cmd:sub(1, #str) == str then ln.addcompletion(c, cmd) end
	end
end)
print("linenoise test: arrows, cyrillic, Tab, Ctrl+D")
while true do
	local line = ln.linenoise("nfqws2> ")
	if not line then out:write("EOF\n"); break end
	out:write("got[" .. #line .. "]: " .. line .. "\n"); out:flush()
	if line == "exit" or line == "quit" then break end
	if line ~= "" then ln.historyadd(line) end
end
out:close()
