-- run on Windows: winws2 --interpreter --lua-init=@lua/zapret-lib.lua --lua-init=@lua/zapret-antidpi.lua --lua-init=@nfq2/winnative/tests/lua/wssize_fixer_syn.lua
-- prints RESULT OK when wssize_fixer restores the window only after a SYN it handled itself
-- wssize_fixer must not inflate the window when its instance did not see the SYN
local cut = 0
instance_cutoff_shim = function() cut = cut + 1 end
direction_cutoff_opposite = function() end
local function run(first_flags)
	cut = 0
	local track = { lua_state = {}, pos = { direct = { tcp = { scale = 8 } } } }
	local function pkt(flags, win, payload, opts)
		local d = { dis = { tcp = { th_flags = flags, th_win = win, options = opts or {} }, payload = payload },
			track = track, arg = { wsize = "1", scale = "1" }, func_instance = "t1", l7payload = payload ~= "" and "tls_client_hello" or "empty",
			outgoing = true }
		if cut == 0 then wssize_fixer({}, d) end -- the engine stops calling an instance after its cutoff
		return d.dis.tcp.th_win
	end
	if first_flags == TH_SYN then
		pkt(TH_SYN, 64240, "", { { kind = TCP_KIND_SCALE, data = bu8(8) } })
	end
	pkt(TH_ACK, 512, "hello")       -- first data: cutoff
	return pkt(TH_ACK, 512, "")      -- later ACK: fixed or untouched
end
local seen = run(TH_SYN)
local unseen = run(TH_ACK)
print("SYN seen   -> window " .. seen .. " (expect 65535)")
print("SYN unseen -> window " .. unseen .. " (expect 512)")
print((seen == 65535 and unseen == 512) and "RESULT OK" or "RESULT BAD")
