"""apply_fooling with tcp_md5 : the options must fit into 40 bytes. Needs "pip install lupa" (LuaJIT), skipped without it."""
import re, sys

try:
    from lupa import luajit21 as lupa
except ImportError:
    print("tcp_options: skipped, no lupa")
    sys.exit(0)
src = open(sys.argv[1], encoding="utf-8").read()
lua = lupa.LuaRuntime(encoding="latin-1")
lua.execute("""
TCP_KIND_END=0 TCP_KIND_NOOP=1 TCP_KIND_MSS=2 TCP_KIND_SCALE=3 TCP_KIND_SACK_PERM=4 TCP_KIND_SACK=5 TCP_KIND_TS=8 TCP_KIND_MD5=19
b_debug=false
function DLOG(s) last_log=s end
function brandom(n) return string.rep("x",n) end
function parse_hex(h) return h end
""")
for name in ("find_tcp_option", "tcp_options_size", "tcp_options_make_room", "apply_fooling"):
    body = re.search(r"^function %s\(.*?^end\n" % name, src, re.S | re.M)
    if body:
        lua.execute(body.group(0))
lua.execute("""
function run(list)
  local o={}
  for i,p in ipairs(list) do o[i]={kind=p[1],data=p[2]>0 and string.rep("d",p[2]) or nil} end
  local dis={tcp={options=o,th_flags=16}}
  apply_fooling({arg={tcp_md5=""},dis=dis},dis)
  local n,kinds=0,{}
  for i,opt in ipairs(dis.tcp.options) do
    n=n+((opt.kind<2) and 1 or 2+(opt.data and #opt.data or 0)); kinds[#kinds+1]=opt.kind
  end
  return n,table.concat(kinds,",")
end
""")
run = lambda *o: lua.globals().run(lua.table_from([lua.table_from(p) for p in o]))
TS, SACK1, SACK3, NOP = (8, 8), (5, 8), (5, 24), (1, 0)
syn = ((2, 2), NOP, (3, 1), (4, 0), TS)
for name, options, want in (
    ("syn keeps everything", syn, "2,1,3,4,8,19"),
    ("ack with a timestamp", (NOP, NOP, TS), "1,1,8,19"),
    ("ack with a timestamp and a SACK block", (NOP, NOP, TS, NOP, NOP, SACK1), "8,5,19"),
    ("ack with three SACK blocks", (NOP, NOP, TS, NOP, NOP, SACK3), "8,19"),
):
    size, kinds = run(*options)
    assert size <= 40 and kinds == want, (name, size, kinds, want)
print("tcp_options: ok")
