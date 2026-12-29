#!/bin/sh
# Native Windows build of winws2.exe without cygwin1.dll. Cross compiled on Linux by llvm-mingw.
#
#   nfq2/winnative/build.sh [x86_64|i686]
#
# The old engine winws.exe (zapret1, https://github.com/bol-van/zapret) is built by the same layer :
#   WN_ENGINE=winws1 ZAPRET1_SRC=/path/to/zapret nfq2/winnative/build.sh
#
# Environment :
#   WN_TOOLCHAIN - directory of llvm-mingw (msvcrt flavour). default : ~/tools/llvm-mingw
#   WN_DEPS      - where luajit and zlib are downloaded and built. default : ~/tools/winws2-deps
#   WN_OPTIMIZE  - optimization flags of the engine. default : -O2
#   WN_LJ_OPTIMIZE - optimization flags of luajit. default : -Os (its hot part is hand written assembler anyway)
#   WN_ENGINE    - winws2 (default) or winws1
#   ZAPRET1_SRC  - checkout of bol-van/zapret, required for winws1
# Result : binaries/my/winnative-<arch>/winws2.exe or winws.exe

set -e

ARCH=${1:-x86_64}
case "$ARCH" in
	x86_64) BITS=64; LJ_CPU= ;;
	i686) BITS=32; LJ_CPU="-msse2 -mfpmath=sse" ;;
	*) echo "unknown arch $ARCH" >&2; exit 1 ;;
esac

HERE=$(cd "$(dirname "$0")" && pwd)
NFQ2=$(dirname "$HERE")
ROOT=$(dirname "$NFQ2")
WN_TOOLCHAIN=${WN_TOOLCHAIN:-$HOME/tools/llvm-mingw}
WN_DEPS=${WN_DEPS:-$HOME/tools/winws2-deps}
WN_OPTIMIZE=${WN_OPTIMIZE:--O2}
WN_LJ_OPTIMIZE=${WN_LJ_OPTIMIZE:--Os}
LUAJIT_RELEASE=2.1-20250826
ZLIB_RELEASE=1.3.2
WN_ENGINE=${WN_ENGINE:-winws2}
case "$WN_ENGINE" in
	winws2) SRC=$NFQ2; SRCROOT=$ROOT; EXE=winws2.exe; RES=windows/res/winws_res$BITS.o; XLIBS="-liphlpapi -lntdll" ;;
	winws1)
		[ -d "${ZAPRET1_SRC:-}/nfq" ] || { echo "set ZAPRET1_SRC to a checkout of bol-van/zapret" >&2; exit 1; }
		SRC=$ZAPRET1_SRC/nfq; SRCROOT=$ZAPRET1_SRC; EXE=winws.exe; RES="windows/res/$BITS/winicon.o windows/res/$BITS/winmanifest.o"; XLIBS="-lwlanapi -liphlpapi" ;;
	*) echo "unknown engine $WN_ENGINE" >&2; exit 1 ;;
esac
TRIPLE=$ARCH-w64-mingw32
DEPS=$WN_DEPS/$ARCH
OUT=$ROOT/binaries/my/winnative-$ARCH

PATH=$WN_TOOLCHAIN/bin:$PATH
export PATH
command -v $TRIPLE-clang >/dev/null || { echo "llvm-mingw not found in $WN_TOOLCHAIN" >&2; exit 1; }

mkdir -p "$DEPS/src" "$DEPS/lib" "$DEPS/include" "$OUT"
# a folder of its own for every run : two builds at once (the hourly automaton and a person, 2026-12-26) wiped the objects of each other
OBJ=$(mktemp -d "$DEPS/obj-$WN_ENGINE.XXXXXX")
trap 'rm -rf "$OBJ"' EXIT
trap 'exit 1' HUP INT TERM

# luajit is rebuilt when the compat header changes
LJ_STAMP=$DEPS/lib/luajit.stamp
LJ_KEY="$LUAJIT_RELEASE $WN_LJ_OPTIMIZE $(cksum < "$HERE/luajit_compat.h")"
if [ ! -f "$DEPS/lib/libluajit-5.1.a" ] || [ "$(cat "$LJ_STAMP" 2>/dev/null)" != "$LJ_KEY" ]; then
	LJ=$DEPS/src/luajit2-$LUAJIT_RELEASE
	[ -d "$LJ" ] || curl -fsSL https://github.com/openresty/luajit2/archive/refs/tags/v$LUAJIT_RELEASE.tar.gz | tar -xz -C "$DEPS/src"
	make -C "$LJ/src" clean >/dev/null 2>&1 || true
	[ $BITS = 32 ] && HOSTCC="gcc -m32" || HOSTCC=gcc
	make -C "$LJ/src" -j"$(nproc)" HOST_CC="$HOSTCC" CROSS=$TRIPLE- TARGET_SYS=Windows BUILDMODE=static \
		XCFLAGS="-DLUAJIT_DISABLE_FFI" CCOPT="$WN_LJ_OPTIMIZE -fomit-frame-pointer" \
		TARGET_CFLAGS="$LJ_CPU -include $HERE/luajit_compat.h" libluajit.a >/dev/null
	mkdir -p "$DEPS/include/luajit-2.1"
	cp "$LJ/src/lua.h" "$LJ/src/lualib.h" "$LJ/src/lauxlib.h" "$LJ/src/luaconf.h" "$LJ/src/luajit.h" "$DEPS/include/luajit-2.1/"
	cp "$LJ/src/libluajit.a" "$DEPS/lib/libluajit-5.1.a"
	echo "$LJ_KEY" > "$LJ_STAMP"
fi

# sqlite : the store of the native orchestrator. amalgamation, sha3-256 checked against sqlite.org
SQLITE_RELEASE=3550000
SQLITE_YEAR=2026
SQLITE_SHA3=d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214
if [ ! -f "$DEPS/src/sqlite-amalgamation-$SQLITE_RELEASE/sqlite3.c" ]; then
	curl -fsSL -o "$DEPS/src/sqlite-$SQLITE_RELEASE.zip" https://www.sqlite.org/$SQLITE_YEAR/sqlite-amalgamation-$SQLITE_RELEASE.zip
	[ "$(python3 -c "import hashlib,sys;print(hashlib.sha3_256(open(sys.argv[1],'rb').read()).hexdigest())" "$DEPS/src/sqlite-$SQLITE_RELEASE.zip")" = "$SQLITE_SHA3" ] || { echo "sqlite checksum mismatch" >&2; exit 1; }
	(cd "$DEPS/src" && unzip -o -q "sqlite-$SQLITE_RELEASE.zip")
fi
SQLITE_DIR=$DEPS/src/sqlite-amalgamation-$SQLITE_RELEASE

if [ ! -f "$DEPS/lib/libz.a" ]; then
	Z=$DEPS/src/zlib-$ZLIB_RELEASE
	[ -d "$Z" ] || curl -fsSL https://github.com/madler/zlib/archive/refs/tags/v$ZLIB_RELEASE.tar.gz | tar -xz -C "$DEPS/src"
	make -C "$Z" -f win32/Makefile.gcc clean >/dev/null 2>&1 || true
	make -C "$Z" -f win32/Makefile.gcc -j"$(nproc)" PREFIX=$TRIPLE- CFLAGS="$WN_OPTIMIZE" libz.a >/dev/null
	cp "$Z/libz.a" "$DEPS/lib/"
	cp "$Z/zlib.h" "$Z/zconf.h" "$DEPS/include/"
fi

# the gui recognizes the banner "github version <ver> (<hash>)". Counted from the upstream tag only: our own *-native tags are
# made from this name, each release made it longer, and since 2026-12-22 the banner was cut off before the hash
GH_VER=$(git -C "$SRCROOT" describe --tags --always --match 'v[0-9]*' --exclude '*native*' 2>/dev/null || echo unknown)
GH_HASH=$(git -C "$SRCROOT" rev-parse HEAD 2>/dev/null || echo unknown)

CFLAGS="-std=gnu99 $WN_OPTIMIZE -flto -ffunction-sections -fdata-sections $LJ_CPU \
	-Wno-address-of-packed-member -Wno-parentheses -Wno-pointer-sign -Wno-logical-op-parentheses -Wno-dangling-else \
	-I$DEPS/include -I$DEPS/include/luajit-2.1 -DLUAJIT -DZAPRET_GH_VER=$GH_VER-native -DZAPRET_GH_HASH=$GH_HASH"

# spawn.posix (a Lua module of --interpreter mode) needs posix_spawn : not on Windows
CFLAGS="$CFLAGS -DHAS_LUASPAWN=0"

cd "$SRC"
W=$HERE
for f in *.c crypto/*.c; do
	# pre/<file>.h : a header force-included before compat.h for one upstream file that needs it
	PRE=; [ -f "$W/pre/$f.h" ] && PRE="-include $W/pre/$f.h"
	$TRIPLE-clang $CFLAGS $PRE -include "$W/compat.h" -I"$W/include" -Iwindows -c "$f" -o "$OBJ/$(echo "$f" | tr / _).o"
done
$TRIPLE-clang $CFLAGS -c "$W/compat.c" -o "$OBJ/winnative_compat.o"
$TRIPLE-clang $CFLAGS -c "$W/args.c" -o "$OBJ/winnative_args.o"
$TRIPLE-clang $CFLAGS -include "$W/compat.h" -I"$W/include" -Iwindows -c "$W/batch.c" -o "$OBJ/winnative_batch.o"
# the incoming data of downloads sniffed by a second handle, not diverted (split.c; started by winws2 only, batch.c of
# both engines calls into it)
$TRIPLE-clang $CFLAGS -Iwindows -c "$W/split.c" -o "$OBJ/winnative_split.o"
$TRIPLE-clang $CFLAGS -c "$W/redirect_core.c" -o "$OBJ/winnative_redirect_core.o"
# packets go back to the network by several threads (batch.c gives them out)
$TRIPLE-clang $CFLAGS -c "$W/send_lanes.c" -o "$OBJ/winnative_send_lanes.o"
$TRIPLE-clang $CFLAGS -c "$W/load_log.c" -o "$OBJ/winnative_load_log.o"
# the packets of the time the engine loads pass untouched (started by winws2 only, batch.c of both engines stops it)
$TRIPLE-clang $CFLAGS -Iwindows -c "$W/early.c" -o "$OBJ/winnative_early.o"
# which part of the filter Windows refuses, one line after a refusal (open_probe.c)
$TRIPLE-clang $CFLAGS -Iwindows -c "$W/open_probe.c" -o "$OBJ/winnative_open_probe.o"
# addresses of heavy transfers go past the engine (exempt.c; started by winws2 with the orchestrator only)
$TRIPLE-clang $CFLAGS -c "$W/exempt.c" -o "$OBJ/winnative_exempt.o"
$TRIPLE-clang $CFLAGS -c "$W/orchestra/orch_direct.c" -o "$OBJ/winnative_orch_direct.o"
# the checks of the list files and the names of the strategies, cheap (fast.c)
FAST=; [ "$WN_ENGINE" = winws2 ] && FAST=-DWN_FAST_NAMES
$TRIPLE-clang $CFLAGS $FAST -include "$W/compat.h" -I"$W/include" -Iwindows -I. -c "$W/fast.c" -o "$OBJ/winnative_fast.o"
# built-in Lua modules of --interpreter mode (luaposix, linenoise) over the posix layer of compat.c; winws2 only
if [ "$WN_ENGINE" = winws2 ]; then
	for f in lua_posix/ext/posix.c lua_linenoise/*.c lua_linenoise/encodings/*.c; do
		$TRIPLE-clang $CFLAGS -Ilua_posix/include -DPACKAGE=\"luaposix\" -DVERSION=\"39\" -include "$W/compat.h" -I"$W/include" -Iwindows \
			-c "$f" -o "$OBJ/mod_$(echo "$f" | tr / _).o"
	done
else
	CFLAGS="$CFLAGS -DHAS_LUAPOSIX=0 -DHAS_LINENOISE=0"
fi
# program filter (--applist): process lookup from WinDivert SOCKET events, upstream lookup as the fallback
WRAP="-Wl,--wrap=file_mod_signature -Wl,--wrap=append_to_list_file"
if [ "$WN_ENGINE" = winws2 ]; then
	$TRIPLE-clang $CFLAGS -Iwindows -c "$W/applist_fast.c" -o "$OBJ/winnative_applist_fast.o"
	$TRIPLE-clang $CFLAGS -include "$W/compat.h" -I"$W/include" -Iwindows -I. -c "$W/applist_fast_params.c" -o "$OBJ/winnative_applist_fast_params.o"
	WRAP="$WRAP -Wl,--wrap=desync_instance -Wl,--wrap=app_process_for_conn -Wl,--wrap=app_cleanup -Wl,--wrap=windivert_init -Wl,--wrap=ConntrackPoolFeed"
	# native orchestrator : choice of the strategy per connection, learning, locks (orchestra/, orch_engine.c)
	$TRIPLE-clang $CFLAGS -c "$W/orchestra/orch_core.c" -o "$OBJ/winnative_orch_core.o"
	$TRIPLE-clang $CFLAGS -c "$W/orchestra/orch_stream.c" -o "$OBJ/winnative_orch_stream.o"
	$TRIPLE-clang $CFLAGS -c "$W/orchestra/orch_events.c" -o "$OBJ/winnative_orch_events.o"
	$TRIPLE-clang $CFLAGS -I"$SQLITE_DIR" -c "$W/orchestra/orch_store.c" -o "$OBJ/winnative_orch_store.o"
	$TRIPLE-clang $(echo "$CFLAGS" | sed 's/-flto//') -DSQLITE_THREADSAFE=1 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_DQS=0 -DSQLITE_DEFAULT_MEMSTATUS=0 \
		-w -c "$SQLITE_DIR/sqlite3.c" -o "$OBJ/winnative_sqlite3.o"
	$TRIPLE-clang $CFLAGS -include "$W/compat.h" -I"$W/include" -Iwindows -I. -I"$W" -c "$W/orch_engine.c" -o "$OBJ/winnative_orch_engine.o"
	WRAP="$WRAP -Wl,--wrap=lua_instance_cutoff_check -Wl,--wrap=lua_shutdown -Wl,--wrap=lua_init -Wl,--wrap=win_sandbox -Wl,--wrap=lua_dlog_error"
	# a closed server address replaced by a working one of the same operator (redirect.c, WN_REDIRECT)
	$TRIPLE-clang $CFLAGS -Iwindows -c "$W/redirect.c" -o "$OBJ/winnative_redirect.o"
	# what the computer is busy with, for the journal (load_watch.c)
	$TRIPLE-clang $CFLAGS -c "$W/load_watch.c" -o "$OBJ/winnative_load_watch.o"
	# the window of a connection opened with wssize (winfix.c)
	$TRIPLE-clang $CFLAGS -c "$W/winfix.c" -o "$OBJ/winnative_winfix.o"
	WRAP="$WRAP -Wl,--wrap=dpi_desync_packet"
fi

[ "$WN_ENGINE" = winws2 ] && LUALIBS="-lluajit-5.1" || LUALIBS=
$TRIPLE-clang $CFLAGS -static -Wl,--gc-sections -Wl,--nxcompat -Wl,--dynamicbase -s $WRAP \
	-o "$OUT/$EXE" "$OBJ"/*.o $RES \
	-L"$DEPS/lib" $LUALIBS -lz -Lwindows/windivert -lwindivert$BITS \
	-lole32 -loleaut32 $XLIBS -lws2_32 -ladvapi32 -luuid -lwinpthread -lfwpuclnt -lrpcrt4

# the engine keeps its administrator rights (owner's decision 2026-12-27, __wrap_win_sandbox in orch_engine.c). Only upstream's
# LowMandatoryLevel calls SetTokenInformation: when it is in the program, an update from upstream gives the rights up again
IMPORTS=$("$WN_TOOLCHAIN/bin/llvm-readobj" --coff-imports "$OUT/$EXE")
if echo "$IMPORTS" | grep -q 'Symbol: SetTokenInformation'; then
	echo "ERROR: $EXE gives up its administrator rights again (win_sandbox / LowMandatoryLevel of upstream). See orch_engine.c, __wrap_win_sandbox" >&2
	rm -f "$OUT/$EXE"
	exit 1
fi
ls -l "$OUT/$EXE"
