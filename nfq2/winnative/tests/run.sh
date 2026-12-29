#!/bin/sh
# Host side tests of the native winws2 build. No windows needed.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
${HOSTCC:-cc} -O1 -Wall -o "$TMP/test_args" "$HERE/test_args.c" "$HERE/../args.c"
python3 "$HERE/test_args.py" "$TMP/test_args"
${HOSTCC:-cc} -std=gnu99 -O1 -Wall -Wextra -o "$TMP/test_orch_core" "$HERE/test_orch_core.c" "$HERE/../orchestra/orch_core.c" -lm
"$TMP/test_orch_core"
${HOSTCC:-cc} -std=gnu99 -O1 -Wall -Wextra -fsanitize=address,undefined -o "$TMP/test_orch_stream" "$HERE/test_orch_stream.c" "$HERE/../orchestra/orch_stream.c"
"$TMP/test_orch_stream"
${HOSTCC:-cc} -std=gnu99 -O1 -Wall -Wextra -o "$TMP/test_redirect" "$HERE/test_redirect.c" "$HERE/../redirect_core.c"
"$TMP/test_redirect"
${HOSTCC:-cc} -std=gnu99 -O1 -Wall -Wextra -fsanitize=address,undefined -o "$TMP/test_orch_direct" "$HERE/test_orch_direct.c" "$HERE/../orchestra/orch_direct.c"
"$TMP/test_orch_direct"
${HOSTCC:-cc} -std=gnu99 -O1 -Wall -Wextra -fsanitize=address,undefined -o "$TMP/test_load_watch" "$HERE/test_load_watch.c"
"$TMP/test_load_watch"
${HOSTCC:-cc} -std=gnu99 -O1 -Wall -Wextra -fsanitize=address,undefined -pthread -o "$TMP/test_send_lanes" "$HERE/test_send_lanes.c" "$HERE/../send_lanes.c"
"$TMP/test_send_lanes"
${HOSTCC:-cc} -std=gnu99 -O1 -Wall -Wextra -o "$TMP/test_load_log" "$HERE/test_load_log.c" "$HERE/../load_log.c"
"$TMP/test_load_log"
${HOSTCC:-cc} -std=gnu99 -O1 -Wall -Wextra -fsanitize=address,undefined -o "$TMP/test_winfix" "$HERE/test_winfix.c" "$HERE/../winfix.c"
"$TMP/test_winfix"
${HOSTCC:-cc} -std=gnu99 -O1 -Wall -Wextra -o "$TMP/test_slept" "$HERE/test_slept.c"
"$TMP/test_slept"
${HOSTCC:-cc} -std=gnu99 -O1 -Wall -Wextra -o "$TMP/test_stood" "$HERE/test_stood.c"
"$TMP/test_stood"
${HOSTCC:-cc} -std=gnu99 -O1 -Wall -Wextra -fsanitize=address,undefined -o "$TMP/test_ask" "$HERE/test_ask.c"
"$TMP/test_ask"
# the store needs the sqlite amalgamation that build.sh downloads
SQ=$(ls -d ${WN_DEPS:-$HOME/tools/winws2-deps}/*/src/sqlite-amalgamation-* 2>/dev/null | head -1)
if [ -n "$SQ" ]; then
	${HOSTCC:-cc} -std=gnu99 -O1 -w -DSQLITE_THREADSAFE=1 -DSQLITE_OMIT_LOAD_EXTENSION -c "$SQ/sqlite3.c" -o "$TMP/sqlite3.o"
	${HOSTCC:-cc} -std=gnu99 -O1 -Wall -Wextra -pthread -I"$SQ" -o "$TMP/test_orch_store" "$HERE/test_orch_store.c" \
		"$HERE/../orchestra/orch_store.c" "$HERE/../orchestra/orch_core.c" "$TMP/sqlite3.o" -lm -ldl
	"$TMP/test_orch_store"
else
	echo "orch_store: skipped, run build.sh once to download sqlite"
fi
python3 "$HERE/test_tcp_options.py" "$HERE/../../../lua/zapret-lib.lua"
python3 "$HERE/check_upstream.py" "$HERE/../.."
