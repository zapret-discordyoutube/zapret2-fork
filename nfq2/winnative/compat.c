// Native Windows (mingw-w64) replacement of the cygwin runtime functions used by winws2.
// Compiled without the unix style headers from winnative/include. Real winsock is used here.

#define WN_COMPAT_IMPL
#include "compat.h"
#include "include/wordexp.h"
#include "include/sys/utsname.h"
#include "include/sys/cygwin.h"
#include "include/ifaddrs.h"
#include "include/glob.h"
#include "include/termios.h"
#include "include/sys/wait.h"
#include "include/sys/ioctl.h"
#include "include/pwd.h"
#include "include/grp.h"
#include <iphlpapi.h>
#include "args.h"

#define WN_PATH_MAX 32768

// ---------------------------------------------------------------- strings and paths

static wchar_t *u8_to_w(const char *s)
{
	int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
	if (n <= 0) return NULL;
	wchar_t *w = (wchar_t*)malloc(n * sizeof(wchar_t));
	if (w && !MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n))
	{
		free(w);
		w = NULL;
	}
	return w;
}
static char *w_to_u8(const wchar_t *w)
{
	int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
	if (n <= 0) return NULL;
	char *s = (char*)malloc(n);
	if (s && !WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL))
	{
		free(s);
		s = NULL;
	}
	return s;
}
static bool is_sep(char c)
{
	return c == '/' || c == '\\';
}
// utf-8 path as it is used inside winws2 => wide windows path. understands /cygdrive/x/ prefix of old configs
static wchar_t *path_to_w(const char *path)
{
	wchar_t *w, *p;
	if (!strncmp(path, "/cygdrive/", 10) && isalpha((unsigned char)path[10]) && (is_sep(path[11]) || !path[11]))
	{
		size_t l = strlen(path);
		char *s = (char*)malloc(l + 2);
		if (!s) return NULL;
		s[0] = path[10];
		s[1] = ':';
		s[2] = '/';
		strcpy(s + 3, path[11] ? path + 12 : "");
		w = u8_to_w(s);
		free(s);
	}
	else
		w = u8_to_w(path);
	if (w)
		for (p = w; *p; p++) if (*p == L'/') *p = L'\\';
	return w;
}
// wide path => absolute wide path. result must be freed
static wchar_t *w_fullpath(const wchar_t *w)
{
	wchar_t *full = (wchar_t*)malloc(WN_PATH_MAX * sizeof(wchar_t));
	if (!full) return NULL;
	DWORD n = GetFullPathNameW(w, WN_PATH_MAX, full, NULL);
	if (!n || n >= WN_PATH_MAX)
	{
		free(full);
		return NULL;
	}
	return full;
}
// wide path => utf-8 with forward slashes, no trailing slash except drive root. result must be freed
static char *w_to_posix(const wchar_t *w)
{
	char *s = w_to_u8(w), *p;
	if (s)
	{
		for (p = s; *p; p++) if (*p == '\\') *p = '/';
		size_t l = strlen(s);
		while (l > 3 && s[l - 1] == '/') s[--l] = 0;
	}
	return s;
}

ssize_t cygwin_conv_path(cygwin_conv_path_t what, const void *from, void *to, size_t size)
{
	wchar_t *w = NULL, *full = NULL;
	char *s = NULL;
	ssize_t res = -1;
	size_t need;

	switch (what & CCP_CONVTYPE_MASK)
	{
	case CCP_WIN_A_TO_POSIX:
	case CCP_WIN_W_TO_POSIX:
		if ((what & CCP_CONVTYPE_MASK) == CCP_WIN_A_TO_POSIX)
		{
			if (!(w = path_to_w((const char*)from))) goto err;
			full = w_fullpath(w);
		}
		else
			full = w_fullpath((const wchar_t*)from);
		if (!full || !(s = w_to_posix(full))) goto err;
		need = strlen(s) + 1;
		if (!size)
			res = (ssize_t)need;
		else if (size >= need)
		{
			memcpy(to, s, need);
			res = 0;
		}
		else
			errno = ENOSPC;
		break;
	case CCP_POSIX_TO_WIN_W:
		if (!(w = path_to_w((const char*)from)) || !(full = w_fullpath(w))) goto err;
		need = (wcslen(full) + 1) * sizeof(wchar_t);
		if (!size)
			res = (ssize_t)need;
		else if (size >= need)
		{
			memcpy(to, full, need);
			res = 0;
		}
		else
			errno = ENOSPC;
		break;
	default:
		errno = EINVAL;
	}
ex:
	free(w);
	free(full);
	free(s);
	return res;
err:
	if (!errno) errno = EINVAL;
	goto ex;
}

char *wn_realpath(const char *path, char *resolved)
{
	wchar_t *w = NULL, *full = NULL;
	char *s = NULL, *res = NULL;

	if (!path || !*path)
	{
		errno = EINVAL;
		return NULL;
	}
	if (!(w = path_to_w(path)) || !(full = w_fullpath(w)))
	{
		errno = ENOENT;
		goto ex;
	}
	if (GetFileAttributesW(full) == INVALID_FILE_ATTRIBUTES)
	{
		errno = ENOENT;
		goto ex;
	}
	if (!(s = w_to_posix(full)))
	{
		errno = ENOMEM;
		goto ex;
	}
	if (resolved)
	{
		if (strlen(s) >= PATH_MAX)
		{
			errno = ENAMETOOLONG;
			goto ex;
		}
		strcpy(resolved, s);
		res = resolved;
	}
	else
	{
		res = s;
		s = NULL;
	}
ex:
	free(w);
	free(full);
	free(s);
	return res;
}

char *get_current_dir_name(void)
{
	wchar_t *w = (wchar_t*)malloc(WN_PATH_MAX * sizeof(wchar_t));
	char *s = NULL;
	if (w)
	{
		DWORD n = GetCurrentDirectoryW(WN_PATH_MAX, w);
		if (n && n < WN_PATH_MAX) s = w_to_posix(w);
		free(w);
	}
	return s;
}
int wn_chdir(const char *path)
{
	wchar_t *w = path_to_w(path);
	if (!w)
	{
		errno = ENOENT;
		return -1;
	}
	int r = _wchdir(w);
	free(w);
	return r;
}

// posix dirname/basename. both separators are accepted. input string is modified
static size_t path_root_len(const char *path)
{
	return (isalpha((unsigned char)path[0]) && path[1] == ':') ? 2 : 0;
}
char *wn_dirname(char *path)
{
	static char dot[] = ".";
	if (!path || !*path) return dot;
	size_t root = path_root_len(path);
	size_t l = strlen(path);
	while (l > root + 1 && is_sep(path[l - 1])) l--;
	while (l > root && !is_sep(path[l - 1])) l--;
	if (l == root)
	{
		// no directory part
		if (!root) return dot;
		path[root] = 0;
		return path;
	}
	while (l > root + 1 && is_sep(path[l - 1])) l--;
	path[l] = 0;
	return path;
}
char *wn_basename(char *path)
{
	static char dot[] = ".";
	if (!path || !*path) return dot;
	size_t root = path_root_len(path);
	size_t l = strlen(path);
	while (l > root + 1 && is_sep(path[l - 1])) path[--l] = 0;
	char *p = path + l;
	while (p > path + root && !is_sep(p[-1])) p--;
	return *p ? p : path + root;
}

// ---------------------------------------------------------------- utf-8 file api

// ---- append mode cache
// upstream writes every log line as fopen("at") + fprintf + fclose. on windows that is several syscalls,
// path conversion and antivirus scan per line. here the file stays open, fclose() flushes at most every WN_APPEND_FLUSH_MS:
// with the debug log on that was one write per line, up to 39000 a second (reports of 26.12.2026). what is left goes out with the next
// receive (wn_files_flush) and at the exit.
// the file is opened with full sharing. if somebody deletes it, it is reopened (checked once per second).
#define WN_APPEND_MAX 4
#define WN_APPEND_FLUSH_MS 100
#define WN_APPEND_BUF 65536
static struct
{
	char *path;
	FILE *F;
	DWORD checked, flushed;
	bool dirty;
} wn_append[WN_APPEND_MAX];

void wn_files_flush(void)
{
	DWORD now = GetTickCount();
	for (int i = 0; i < WN_APPEND_MAX; i++)
		if (wn_append[i].dirty && now - wn_append[i].flushed >= WN_APPEND_FLUSH_MS)
		{
			fflush(wn_append[i].F);
			wn_append[i].flushed = now;
			wn_append[i].dirty = false;
		}
}

static FILE *append_open(const wchar_t *w, bool binary_plus)
{
	HANDLE h = CreateFileW(w, binary_plus ? (GENERIC_READ | FILE_APPEND_DATA) : FILE_APPEND_DATA,
		FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
	if (h == INVALID_HANDLE_VALUE)
	{
		errno = GetLastError() == ERROR_ACCESS_DENIED ? EACCES : ENOENT;
		return NULL;
	}
	int fd = _open_osfhandle((intptr_t)h, _O_APPEND | _O_BINARY);
	if (fd < 0)
	{
		CloseHandle(h);
		return NULL;
	}
	FILE *F = _fdopen(fd, "ab");
	if (!F) _close(fd);
	return F;
}
static bool append_stale(FILE *F)
{
	// deleted file with an open handle stays in "delete pending" state
	FILE_STANDARD_INFO si;
	HANDLE h = (HANDLE)_get_osfhandle(_fileno(F));
	return h == INVALID_HANDLE_VALUE || !GetFileInformationByHandleEx(h, FileStandardInfo, &si, sizeof(si)) || si.DeletePending || !si.NumberOfLinks;
}
static FILE *append_get(const char *path, const char *mode)
{
	int i, free_slot = -1;
	for (i = 0; i < WN_APPEND_MAX; i++)
	{
		if (!wn_append[i].path)
		{
			if (free_slot < 0) free_slot = i;
		}
		else if (!strcmp(wn_append[i].path, path))
			return wn_append[i].F;
	}
	wchar_t *w = path_to_w(path);
	if (!w)
	{
		errno = ENOENT;
		return NULL;
	}
	FILE *F = append_open(w, strchr(mode, '+') != NULL);
	free(w);
	if (F && free_slot >= 0 && (wn_append[free_slot].path = strdup(path)))
	{
		wn_append[free_slot].F = F;
		wn_append[free_slot].checked = GetTickCount();
		wn_append[free_slot].flushed = 0;
		wn_append[free_slot].dirty = false;
		setvbuf(F, NULL, _IOFBF, WN_APPEND_BUF);
	}
	// no free slot : the caller gets an ordinary stream and fclose() really closes it
	return F;
}
int wn_fclose(FILE *f)
{
	for (int i = 0; i < WN_APPEND_MAX; i++)
		if (wn_append[i].path && wn_append[i].F == f)
		{
			int r = ferror(f) ? EOF : 0;
			DWORD now = GetTickCount();
			wn_append[i].dirty = true;
			wn_files_flush();
			if (now - wn_append[i].checked >= 1000)
			{
				wn_append[i].checked = now;
				if (append_stale(f))
				{
					fclose(f);
					free(wn_append[i].path);
					wn_append[i].path = NULL;
					wn_append[i].F = NULL;
					wn_append[i].dirty = false;
				}
			}
			return r;
		}
	return fclose(f);
}

FILE *wn_fopen(const char *path, const char *mode)
{
	if (mode[0] == 'a') return append_get(path, mode);

	wchar_t wmode[16];
	size_t i;
	bool bt = false;
	for (i = 0; mode[i] && i < 12; i++)
	{
		wmode[i] = (unsigned char)mode[i];
		if (mode[i] == 'b' || mode[i] == 't') bt = true;
	}
	// cygwin does not translate line ends
	if (!bt) wmode[i++] = L'b';
	wmode[i] = 0;
	wchar_t *w = path_to_w(path);
	if (!w)
	{
		errno = ENOENT;
		return NULL;
	}
	FILE *F = _wfopen(w, wmode);
	free(w);
	return F;
}
int wn_open(const char *path, int flags, ...)
{
	int mode = 0;
	if (flags & _O_CREAT)
	{
		va_list ap;
		va_start(ap, flags);
		mode = va_arg(ap, int);
		va_end(ap);
	}
	wchar_t *w = path_to_w(path);
	if (!w)
	{
		errno = ENOENT;
		return -1;
	}
	if (!(flags & _O_TEXT)) flags |= _O_BINARY;
	int fd = _wopen(w, flags, mode ? (_S_IREAD | _S_IWRITE) : 0);
	free(w);
	return fd;
}
int wn_stat(const char *path, struct wn_stat *st)
{
	struct __stat64 s;
	wchar_t *w = path_to_w(path);
	if (!w)
	{
		errno = ENOENT;
		return -1;
	}
	// _wstat does not like trailing separators except drive root
	size_t l = wcslen(w);
	while (l > 3 && w[l - 1] == L'\\') w[--l] = 0;
	int r = _wstat64(w, &s);
	if (!r)
	{
		memset(st, 0, sizeof(*st));
		st->st_dev = s.st_dev;
		st->st_ino = s.st_ino;
		st->st_mode = s.st_mode;
		st->st_nlink = s.st_nlink;
		st->st_size = s.st_size;
		st->st_atim.tv_sec = s.st_atime;
		st->st_ctim.tv_sec = s.st_ctime;
		st->st_mtim.tv_sec = s.st_mtime;
		st->st_blksize = 4096;
		st->st_blocks = (s.st_size + 511) / 512;
		// sub-second part of modification time. reload check relies on seconds only
		WIN32_FILE_ATTRIBUTE_DATA fa;
		if (GetFileAttributesExW(w, GetFileExInfoStandard, &fa))
		{
			uint64_t ft = ((uint64_t)fa.ftLastWriteTime.dwHighDateTime << 32) | fa.ftLastWriteTime.dwLowDateTime;
			st->st_mtim.tv_nsec = (long)((ft % 10000000ULL) * 100);
		}
	}
	free(w);
	return r;
}
// like stat, but a symbolic link (reparse point) is reported as S_IFLNK and is not followed
int wn_lstat(const char *path, struct wn_stat *st)
{
	wchar_t *w = path_to_w(path);
	if (!w) { errno = ENOENT; return -1; }
	DWORD attr = GetFileAttributesW(w);
	free(w);
	if (attr == INVALID_FILE_ATTRIBUTES) { errno = ENOENT; return -1; }
	if (!(attr & FILE_ATTRIBUTE_REPARSE_POINT)) return wn_stat(path, st);
	if (wn_stat(path, st)) memset(st, 0, sizeof(*st)); // a dangling link still exists as a link
	st->st_mode = (unsigned short)(S_IFLNK | 0777);
	errno = 0;
	return 0;
}
int wn_fstat(int fd, struct wn_stat *st)
{
	struct __stat64 s;
	if (_fstat64(fd, &s)) return -1;
	memset(st, 0, sizeof(*st));
	st->st_dev = s.st_dev;
	st->st_ino = s.st_ino;
	st->st_mode = s.st_mode;
	st->st_nlink = s.st_nlink;
	st->st_size = s.st_size;
	st->st_atim.tv_sec = s.st_atime;
	st->st_ctim.tv_sec = s.st_ctime;
	st->st_mtim.tv_sec = s.st_mtime;
	st->st_blksize = 4096;
	st->st_blocks = (s.st_size + 511) / 512;
	return 0;
}
int wn_unlink(const char *path)
{
	wchar_t *w = path_to_w(path);
	if (!w)
	{
		errno = ENOENT;
		return -1;
	}
	int r = _wunlink(w);
	free(w);
	return r;
}
int wn_access(const char *path, int mode)
{
	wchar_t *w = path_to_w(path);
	if (!w)
	{
		errno = ENOENT;
		return -1;
	}
	// X_OK is not supported by msvcrt and causes invalid parameter
	int r = _waccess(w, mode & 6);
	free(w);
	return r;
}
int wn_rename(const char *from, const char *to)
{
	wchar_t *w1 = path_to_w(from), *w2 = path_to_w(to);
	int r = -1;
	if (w1 && w2)
	{
		// posix rename replaces existing file
		if (MoveFileExW(w1, w2, MOVEFILE_REPLACE_EXISTING))
			r = 0;
		else
			errno = GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND ? ENOENT : EACCES;
	}
	else
		errno = ENOENT;
	free(w1);
	free(w2);
	return r;
}
int wn_mkdir(const char *path)
{
	wchar_t *w = path_to_w(path);
	if (!w)
	{
		errno = ENOENT;
		return -1;
	}
	int r = _wmkdir(w);
	free(w);
	return r;
}
int wn_setvbuf(FILE *f, char *buf, int mode, size_t size)
{
	if (mode == _IOLBF) return setvbuf(f, NULL, _IOFBF, 4096);
	return setvbuf(f, buf, mode, size);
}
static inline void std_flush(FILE *f)
{
	if (f == stdout || f == stderr) fflush(f);
}
int wn_vfprintf(FILE *f, const char *fmt, va_list ap)
{
	int r = vfprintf(f, fmt, ap);
	std_flush(f);
	return r;
}
int wn_vprintf(const char *fmt, va_list ap)
{
	return wn_vfprintf(stdout, fmt, ap);
}
int wn_printf(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	int r = wn_vfprintf(stdout, fmt, ap);
	va_end(ap);
	return r;
}
int wn_fprintf(FILE *f, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	int r = wn_vfprintf(f, fmt, ap);
	va_end(ap);
	return r;
}
int wn_fputs(const char *s, FILE *f)
{
	int r = fputs(s, f);
	std_flush(f);
	return r;
}
int wn_puts(const char *s)
{
	int r = puts(s);
	fflush(stdout);
	return r;
}
int wn_fputc(int c, FILE *f)
{
	int r = fputc(c, f);
	if (c == '\n') std_flush(f);
	return r;
}
size_t wn_fwrite(const void *ptr, size_t size, size_t n, FILE *f)
{
	size_t r = fwrite(ptr, size, n, f);
	std_flush(f);
	return r;
}

// ---------------------------------------------------------------- libc

static uint64_t rnd_state = 0x853c49e6748fea9bULL;
void wn_srandom(unsigned int seed)
{
	rnd_state = ((uint64_t)seed << 32) ^ (uint64_t)GetCurrentProcessId() ^ ((uint64_t)GetTickCount() << 16) ^ 0x9e3779b97f4a7c15ULL;
}
long wn_random(void)
{
	// xorshift64*. result is 31 bit like posix random()
	uint64_t x = rnd_state;
	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	rnd_state = x;
	return (long)(((x * 0x2545F4914F6CDD1DULL) >> 33) & 0x7FFFFFFF);
}

BOOLEAN NTAPI SystemFunction036(PVOID RandomBuffer, ULONG RandomBufferLength);
ssize_t getrandom(void *ptr, size_t len, unsigned int flags)
{
	(void)flags;
	if (len > 0x10000000) len = 0x10000000;
	if (!SystemFunction036(ptr, (ULONG)len))
	{
		errno = EIO;
		return -1;
	}
	return (ssize_t)len;
}

void *memmem(const void *haystack, size_t haystacklen, const void *needle, size_t needlelen)
{
	const uint8_t *h = (const uint8_t*)haystack, *n = (const uint8_t*)needle;
	if (!needlelen) return (void*)h;
	if (haystacklen < needlelen) return NULL;
	const uint8_t *end = h + haystacklen - needlelen;
	for (; h <= end; h++)
	{
		h = (const uint8_t*)memchr(h, *n, end - h + 1);
		if (!h) return NULL;
		if (!memcmp(h, n, needlelen)) return (void*)h;
	}
	return NULL;
}
char *strndup(const char *s, size_t n)
{
	size_t l = strnlen(s, n);
	char *d = (char*)malloc(l + 1);
	if (d)
	{
		memcpy(d, s, l);
		d[l] = 0;
	}
	return d;
}
int setenv(const char *name, const char *value, int overwrite)
{
	if (!name || !*name || strchr(name, '='))
	{
		errno = EINVAL;
		return -1;
	}
	if (!overwrite && getenv(name)) return 0;
	size_t l = strlen(name) + strlen(value) + 2;
	char *s = (char*)malloc(l);
	if (!s)
	{
		errno = ENOMEM;
		return -1;
	}
	snprintf(s, l, "%s=%s", name, value);
	// msvcrt copies the string
	int r = _putenv(s);
	free(s);
	return r;
}
int unsetenv(const char *name)
{
	return setenv(name, "", 1);
}
time_t timegm(struct tm *tm)
{
	return _mkgmtime(tm);
}

static char last_zone[16] = "GMT";
struct tm *wn_localtime_r(const time_t *t, struct tm *tm)
{
	struct tm *p = localtime(t);
	if (!p) return NULL;
	*tm = *p;
	struct tm g = *p;
	g.tm_isdst = 0;
	long long off = (long long)_mkgmtime(&g) - (long long)*t;
	long long a = off < 0 ? -off : off;
	if (a % 3600)
		snprintf(last_zone, sizeof(last_zone), "UTC%c%02d:%02d", off < 0 ? '-' : '+', (int)(a / 3600), (int)(a % 3600 / 60));
	else
		snprintf(last_zone, sizeof(last_zone), "UTC%c%02d", off < 0 ? '-' : '+', (int)(a / 3600));
	return tm;
}
struct tm *wn_gmtime_r(const time_t *t, struct tm *tm)
{
	struct tm *p = gmtime(t);
	if (!p) return NULL;
	*tm = *p;
	strcpy(last_zone, "GMT");
	return tm;
}
const char *wn_last_zone(void)
{
	return last_zone;
}

// no process model of unix. --daemon is not supported in native build
pid_t fork(void)
{
	errno = ENOSYS;
	return -1;
}
pid_t setsid(void)
{
	errno = ENOSYS;
	return -1;
}
pid_t getppid(void)
{
	return 0;
}
int chown(const char *path, uid_t owner, gid_t group)
{
	(void)path; (void)owner; (void)group;
	return 0;
}
uid_t getuid(void)
{
	return 0;
}

typedef LONG (WINAPI *t_RtlGetVersion)(OSVERSIONINFOW *);
int uname(struct utsname *u)
{
	OSVERSIONINFOW vi;
	DWORD sz;
	memset(u, 0, sizeof(*u));
	memset(&vi, 0, sizeof(vi));
	vi.dwOSVersionInfoSize = sizeof(vi);
	// GetVersionEx lies without manifest. ntdll tells the truth
	t_RtlGetVersion f = (t_RtlGetVersion)(void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion");
	if (f) f(&vi);
	// lua code detects windows by "CYGWIN" prefix of sysname. keep the format of cygwin
	snprintf(u->sysname, sizeof(u->sysname), "CYGWIN_NT-%u.%u-%u", (unsigned)vi.dwMajorVersion, (unsigned)vi.dwMinorVersion, (unsigned)vi.dwBuildNumber);
	snprintf(u->release, sizeof(u->release), "%u.%u.%u", (unsigned)vi.dwMajorVersion, (unsigned)vi.dwMinorVersion, (unsigned)vi.dwBuildNumber);
	snprintf(u->version, sizeof(u->version), "native");
	sz = sizeof(u->nodename);
	if (!GetComputerNameA(u->nodename, &sz)) *u->nodename = 0;
#ifdef _WIN64
	strcpy(u->machine, "x86_64");
#else
	strcpy(u->machine, "i686");
#endif
	return 0;
}

// ---------------------------------------------------------------- signals

#define WN_NSIG 32
static void (*sig_handlers[WN_NSIG])(int);
static void ctl_init(void);
static bool ctrl_installed = false;

static BOOL WINAPI ctrl_handler(DWORD type)
{
	int sig = (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT) ? SIGINT : SIGTERM;
	void (*h)(int) = sig_handlers[sig];
	if (!h) return FALSE;
	fprintf(stderr, "stop asked by Windows: console event %u (%s)\n", (unsigned)type,
		type == CTRL_C_EVENT ? "Ctrl+C" : type == CTRL_BREAK_EVENT ? "Ctrl+Break" : type == CTRL_CLOSE_EVENT ? "the console is closed" :
		type == CTRL_LOGOFF_EVENT ? "the user signs out" : type == CTRL_SHUTDOWN_EVENT ? "the computer shuts down" : "?");
	h(sig);
	// windows kills the process as soon as handler returns on close/logoff/shutdown. give main loop a chance to clean up
	if (type != CTRL_C_EVENT && type != CTRL_BREAK_EVENT) Sleep(3000);
	return TRUE;
}
int sigaction(int sig, const struct sigaction *act, struct sigaction *oact)
{
	if (sig <= 0 || sig >= WN_NSIG)
	{
		errno = EINVAL;
		return -1;
	}
	if (oact)
	{
		memset(oact, 0, sizeof(*oact));
		oact->sa_handler = sig_handlers[sig];
	}
	if (act)
	{
		sig_handlers[sig] = (act->sa_handler == SIG_DFL || act->sa_handler == SIG_IGN) ? NULL : act->sa_handler;
		ctl_init();
		if (!ctrl_installed && (sig == SIGINT || sig == SIGTERM))
		{
			SetConsoleCtrlHandler(ctrl_handler, TRUE);
			ctrl_installed = true;
		}
	}
	return 0;
}

void (*wn_signal(int sig, void (*handler)(int)))(int)
{
	struct sigaction sa, old;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = handler;
	if (sigaction(sig, &sa, &old)) return SIG_ERR;
	return old.sa_handler ? old.sa_handler : SIG_DFL;
}

// ---------------------------------------------------------------- control
// there is no kill -HUP on windows. every unix signal of winws2 gets a named event :
//   Global\winws2_sig_<pid>_hup   reload lists
//   Global\winws2_sig_<pid>_usr1  dump conntrack
//   Global\winws2_sig_<pid>_usr2  dump autohostlist counters and ip cache
//   Global\winws2_sig_<pid>_term  graceful stop
// events are polled from the main thread (at most every 50 ms), so handlers run in the main thread.
// "winws2 --wn-signal=<hup|usr1|usr2|term>[:<pid>]" sets the event. without pid - for every running winws2.

static const struct
{
	const char *name;
	int sig;
} wn_ctl_sigs[] = { { "hup", SIGHUP }, { "usr1", SIGUSR1 }, { "usr2", SIGUSR2 }, { "term", SIGTERM } };
#define WN_CTL_COUNT (sizeof(wn_ctl_sigs) / sizeof(*wn_ctl_sigs))
static HANDLE wn_ctl_events[WN_CTL_COUNT];
static bool wn_ctl_ready = false;
static DWORD wn_ctl_tick = 0;

static void ctl_event_name(char *buf, size_t size, DWORD pid, const char *name)
{
	snprintf(buf, size, "Global\\winws2_sig_%u_%s", (unsigned)pid, name);
}
static void ctl_init(void)
{
	char name[64];
	if (wn_ctl_ready) return;
	wn_ctl_ready = true;
	for (size_t i = 0; i < WN_CTL_COUNT; i++)
	{
		ctl_event_name(name, sizeof(name), GetCurrentProcessId(), wn_ctl_sigs[i].name);
		wn_ctl_events[i] = CreateEventA(NULL, FALSE, FALSE, name);
	}
}
void wn_control_poll(void)
{
	if (!wn_ctl_ready) return;
	DWORD now = GetTickCount();
	if (now - wn_ctl_tick < 50) return;
	wn_ctl_tick = now;
	for (size_t i = 0; i < WN_CTL_COUNT; i++)
		if (wn_ctl_events[i] && WaitForSingleObject(wn_ctl_events[i], 0) == WAIT_OBJECT_0)
		{
			void (*h)(int) = sig_handlers[wn_ctl_sigs[i].sig];
			if (wn_ctl_sigs[i].sig == SIGTERM) fprintf(stderr, "stop asked by a program: command term\n");
			if (h)
				h(wn_ctl_sigs[i].sig);
			else if (wn_ctl_sigs[i].sig == SIGTERM)
				exit(0); // default action of the signal. zapret1 has no handler for it
		}
}
DWORD wn_split_wait(HANDLE h, DWORD ms); /* split.c: the sniffed incoming data wakes the upstream's wait too */
DWORD wn_WaitForSingleObject(HANDLE h, DWORD ms)
{
	DWORD r = wn_split_wait(h, ms);
	wn_control_poll();
	return r;
}
// returns process exit code
static int ctl_send(const char *spec)
{
	char sig[16], name[64];
	const char *colon = strchr(spec, ':');
	size_t l = colon ? (size_t)(colon - spec) : strlen(spec), i;
	DWORD pid = colon ? (DWORD)strtoul(colon + 1, NULL, 10) : 0;
	int sent = 0;

	if (l >= sizeof(sig)) l = sizeof(sig) - 1;
	memcpy(sig, spec, l);
	sig[l] = 0;
	for (i = 0; i < WN_CTL_COUNT && strcmp(sig, wn_ctl_sigs[i].name); i++);
	if (i == WN_CTL_COUNT || (colon && !pid))
	{
		fprintf(stderr, "usage: --wn-signal=<hup|usr1|usr2|term>[:<pid>]\n");
		return 2;
	}
	// event names contain pid. without pid try every process
	DWORD pids[4096], cb = 0, n = 1;
	if (pid)
		pids[0] = pid;
	else
	{
		BOOL WINAPI K32EnumProcesses(DWORD *lpidProcess, DWORD cb, DWORD *lpcbNeeded);
		if (!K32EnumProcesses(pids, sizeof(pids), &cb)) cb = 0;
		n = cb / sizeof(DWORD);
	}
	for (DWORD k = 0; k < n; k++)
	{
		if (pids[k] == GetCurrentProcessId()) continue;
		ctl_event_name(name, sizeof(name), pids[k], sig);
		HANDLE h = OpenEventA(EVENT_MODIFY_STATE, FALSE, name);
		if (h)
		{
			if (SetEvent(h))
			{
				printf("%s sent to pid %u\n", sig, (unsigned)pids[k]);
				sent++;
			}
			CloseHandle(h);
		}
	}
	if (!sent) fprintf(stderr, "no running engine accepted the signal\n");
	return sent ? 0 : 1;
}

// ---------------------------------------------------------------- sockets
// winws2 needs sockets only to ask the system which source address is used to reach a target :
// socket(DGRAM) + connect + getsockname + close. fake descriptors keep msvcrt close() away from winsock handles.

#define WN_SOCK_BASE 0x40000000
#define WN_SOCK_MAX 8
static struct
{
	bool used;
	int family;
	struct sockaddr_storage peer;
	int peerlen;
} wn_socks[WN_SOCK_MAX];

// one adapter by its number : IANA type, the name the user sees and the name of the driver (UTF-8). GetIfEntry2 answers in
// 0.1 ms ; the list of all adapters (GetAdaptersAddresses) took up to 800 ms while a VPN was starting (win10, 2026-12-24)
typedef DWORD (WINAPI *t_GetIfEntry2)(PMIB_IF_ROW2);
bool wn_adapter_get(unsigned int idx, struct wn_adapter *out)
{
	static t_GetIfEntry2 ge;
	if (!ge)
	{
		HMODULE lib = LoadLibraryW(L"iphlpapi.dll");
		ge = lib ? (t_GetIfEntry2)(void*)GetProcAddress(lib, "GetIfEntry2") : NULL;
		if (!ge) return false;
	}
	MIB_IF_ROW2 row;
	memset(&row, 0, sizeof(row));
	row.InterfaceIndex = idx;
	if (!idx || ge(&row) != NO_ERROR) return false;
	out->type = row.Type;
	if (!WideCharToMultiByte(CP_UTF8, 0, row.Alias, -1, out->name, sizeof(out->name), NULL, NULL)) *out->name = 0;
	if (!WideCharToMultiByte(CP_UTF8, 0, row.Description, -1, out->driver, sizeof(out->driver), NULL, NULL)) *out->driver = 0;
	return true;
}

// getifaddrs : every unicast address of every adapter, one node per address. the node, its address and the
// adapter name sit in one allocation, so freeifaddrs frees node by node. iphlpapi is loaded at run time :
// winws.exe (zapret1) links compat.c too and must not get a new import for a function it never calls.
typedef ULONG (WINAPI *t_GetAdaptersAddresses)(ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG);
int getifaddrs(struct ifaddrs **ifap)
{
	if (!ifap) { errno = EINVAL; return -1; }
	*ifap = NULL;
	HMODULE lib = LoadLibraryW(L"iphlpapi.dll");
	t_GetAdaptersAddresses gaa = lib ? (t_GetAdaptersAddresses)(void*)GetProcAddress(lib, "GetAdaptersAddresses") : NULL;
	if (!gaa) { errno = ENOSYS; return -1; }
	ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_FRIENDLY_NAME;
	ULONG size = 16384, rc;
	PIP_ADAPTER_ADDRESSES aa = NULL;
	for (int tries = 0; tries < 4; tries++)
	{
		free(aa);
		if (!(aa = (PIP_ADAPTER_ADDRESSES)malloc(size))) { errno = ENOMEM; return -1; }
		rc = gaa(AF_UNSPEC, flags, NULL, aa, &size);
		if (rc != ERROR_BUFFER_OVERFLOW) break;
	}
	if (rc == ERROR_NO_DATA) { free(aa); return 0; }
	if (rc != NO_ERROR) { free(aa); errno = EIO; return -1; }
	struct ifaddrs *head = NULL, **tail = &head;
	for (PIP_ADAPTER_ADDRESSES a = aa; a; a = a->Next)
	{
		size_t nlen = a->AdapterName ? strlen(a->AdapterName) + 1 : 1;
		for (PIP_ADAPTER_UNICAST_ADDRESS u = a->FirstUnicastAddress; u; u = u->Next)
		{
			int alen = u->Address.iSockaddrLength;
			if (!u->Address.lpSockaddr || alen <= 0 || alen > (int)sizeof(struct sockaddr_storage)) continue;
			struct ifaddrs *n = (struct ifaddrs*)calloc(1, sizeof(*n) + sizeof(struct sockaddr_storage) + nlen);
			if (!n) { freeifaddrs(head); free(aa); errno = ENOMEM; return -1; }
			struct sockaddr *sa = (struct sockaddr*)(n + 1);
			memcpy(sa, u->Address.lpSockaddr, alen);
			n->ifa_addr = sa;
			n->ifa_name = (char*)sa + sizeof(struct sockaddr_storage);
			if (a->AdapterName) memcpy(n->ifa_name, a->AdapterName, nlen);
			n->ifa_flags = a->OperStatus == IfOperStatusUp ? 1 : 0; // IFF_UP
			*tail = n;
			tail = &n->ifa_next;
		}
	}
	free(aa);
	*ifap = head;
	return 0;
}
void freeifaddrs(struct ifaddrs *ifa)
{
	while (ifa)
	{
		struct ifaddrs *next = ifa->ifa_next;
		free(ifa);
		ifa = next;
	}
}

// ---- POSIX for the built-in Lua modules (compat_posix.h): luaposix and linenoise, only in --interpreter mode.
// What has a windows meaning works; the rest fails with ENOSYS (as luaposix does on systems without the call).

int fcntl(int fd, int cmd, ...)
{
	va_list ap;
	va_start(ap, cmd);
	intptr_t arg = va_arg(ap, intptr_t);
	va_end(ap);
	HANDLE h = (HANDLE)_get_osfhandle(fd);
	if (h == INVALID_HANDLE_VALUE) { errno = EBADF; return -1; }
	DWORD flags;
	switch (cmd)
	{
	case F_DUPFD:
		return _dup(fd);
	case F_GETFD:
		if (!GetHandleInformation(h, &flags)) { errno = EBADF; return -1; }
		return (flags & HANDLE_FLAG_INHERIT) ? 0 : FD_CLOEXEC;
	case F_SETFD:
		if (!SetHandleInformation(h, HANDLE_FLAG_INHERIT, (arg & FD_CLOEXEC) ? 0 : HANDLE_FLAG_INHERIT)) { errno = EBADF; return -1; }
		return 0;
	case F_GETFL:
		return O_RDWR;
	case F_SETFL:
		return 0;
	default:
		errno = ENOSYS; // locks and owners
		return -1;
	}
}

int mkfifo(const char *path, mode_t mode) { (void)path; (void)mode; errno = ENOSYS; return -1; }
int wn_pipe(int fds[2]) { return _pipe(fds, 65536, _O_BINARY); }
int fsync(int fd) { return _commit(fd); }

#include "include/poll.h"
// poll() for posix.poll: Windows has none for pipes and consoles, so they are looked at every few ms
static short poll_look(const struct pollfd *p)
{
	HANDLE h = (HANDLE)_get_osfhandle((int)p->fd);
	if (h == INVALID_HANDLE_VALUE || h == (HANDLE)(intptr_t)-2) return POLLNVAL;
	DWORD n = 0, mode;
	if (GetFileType(h) == FILE_TYPE_PIPE)
	{
		if (PeekNamedPipe(h, NULL, 0, NULL, &n, NULL)) return n ? p->events & POLLIN : 0;
		// the end for writing cannot be looked into: a write waits if the pipe is full
		return GetLastError() == ERROR_BROKEN_PIPE ? POLLHUP : p->events & POLLOUT;
	}
	if (GetConsoleMode(h, &mode) && GetNumberOfConsoleInputEvents(h, &n))
	{
		// only a pressed key gives something to read
		INPUT_RECORD r;
		while (PeekConsoleInputW(h, &r, 1, &n) && n)
		{
			if (r.EventType == KEY_EVENT && r.Event.KeyEvent.bKeyDown) return p->events & POLLIN;
			if (!ReadConsoleInputW(h, &r, 1, &n)) break;
		}
		return 0;
	}
	return p->events & (POLLIN | POLLOUT); // files, NUL, the screen: always ready
}

int poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
	ULONGLONG start = GetTickCount64();
	for (;;)
	{
		int ready = 0;
		for (nfds_t i = 0; i < nfds; i++)
		{
			fds[i].revents = (int)fds[i].fd < 0 ? 0 : poll_look(fds + i);
			if (fds[i].revents) ready++;
		}
		ULONGLONG spent = GetTickCount64() - start;
		if (ready || (timeout >= 0 && spent >= (ULONGLONG)timeout)) return ready;
		ULONGLONG left = timeout < 0 ? 10 : (ULONGLONG)timeout - spent;
		Sleep(left < 10 ? (DWORD)left : 10);
	}
}

void sync(void) {}
unsigned int alarm(unsigned int seconds) { (void)seconds; errno = ENOSYS; return 0; }
int nice(int inc) { (void)inc; return 0; }

long pathconf(const char *path, int name)
{
	(void)path;
	switch (name)
	{
	case _PC_LINK_MAX: return 1024;
	case _PC_MAX_CANON: case _PC_MAX_INPUT: case _PC_NAME_MAX: return 255;
	case _PC_PATH_MAX: return 32767;
	case _PC_PIPE_BUF: return 4096;
	case _PC_CHOWN_RESTRICTED: case _PC_NO_TRUNC: return 1;
	case _PC_VDISABLE: return 0;
	}
	errno = EINVAL;
	return -1;
}

long sysconf(int name)
{
	SYSTEM_INFO si;
	switch (name)
	{
	case _SC_ARG_MAX: return 32767;
	case _SC_CHILD_MAX: return 65536;
	case _SC_CLK_TCK: return 1000;
	case _SC_NGROUPS_MAX: return 0;
	case _SC_OPEN_MAX: return _getmaxstdio();
	case _SC_PAGESIZE: GetSystemInfo(&si); return si.dwPageSize;
	case _SC_JOB_CONTROL: case _SC_SAVED_IDS: return 0;
	case _SC_VERSION: return 200809L;
	case _SC_STREAM_MAX: return _getmaxstdio();
	case _SC_TZNAME_MAX: return 64;
	}
	errno = EINVAL;
	return -1;
}

char *ttyname(int fd) { if (_isatty(fd)) return "CON"; errno = ENOTTY; return NULL; }
char *ctermid(char *s) { static char con[] = "CON"; if (s) { strcpy(s, con); return s; } return con; }
pid_t tcgetpgrp(int fd) { (void)fd; errno = ENOSYS; return -1; }
int tcsetpgrp(int fd, pid_t pgrp) { (void)fd; (void)pgrp; errno = ENOSYS; return -1; }
uid_t geteuid(void) { return getuid(); }
gid_t getgid(void) { return 0; }
gid_t getegid(void) { return 0; }
int getgroups(int size, gid_t list[]) { (void)size; (void)list; return 0; }
pid_t getpgrp(void) { return (pid_t)GetCurrentProcessId(); }
int setuid(uid_t uid) { (void)uid; errno = ENOSYS; return -1; }
int seteuid(uid_t uid) { (void)uid; errno = ENOSYS; return -1; }
int setgid(gid_t gid) { (void)gid; errno = ENOSYS; return -1; }
int setegid(gid_t gid) { (void)gid; errno = ENOSYS; return -1; }
int setpgid(pid_t pid, pid_t pgid) { (void)pid; (void)pgid; errno = ENOSYS; return -1; }
int lchown(const char *path, uid_t owner, gid_t group) { return chown(path, owner, group); }
struct passwd *getpwnam(const char *name) { (void)name; return NULL; }
struct group *getgrnam(const char *name) { (void)name; return NULL; }
int killpg(pid_t pgrp, int sig) { (void)pgrp; (void)sig; errno = ENOSYS; return -1; }

char *getlogin(void)
{
	static char name[256];
	wchar_t w[256];
	DWORD n = 256;
	if (!GetUserNameW(w, &n)) { errno = ENOENT; return NULL; }
	if (!WideCharToMultiByte(CP_UTF8, 0, w, -1, name, sizeof(name), NULL, NULL)) return NULL;
	return name;
}

int sigprocmask(int how, const sigset_t *set, sigset_t *oset)
{
	(void)how; (void)set;
	if (oset) *oset = 0; // there is nothing to block: windows has no unix signals
	return 0;
}

// a process stopped by kill() exits with 128 + signal, the way a shell reports a signalled process
int kill(pid_t pid, int sig)
{
	if (pid <= 0) { errno = ENOSYS; return -1; }
	HANDLE h = OpenProcess(sig ? PROCESS_TERMINATE : PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
	if (!h) { errno = GetLastError() == ERROR_ACCESS_DENIED ? EPERM : ESRCH; return -1; }
	BOOL ok = TRUE;
	if (sig) ok = TerminateProcess(h, 128 + (sig & 0x7f));
	CloseHandle(h);
	if (!ok) { errno = EPERM; return -1; }
	return 0;
}

pid_t waitpid(pid_t pid, int *status, int options)
{
	if (pid <= 0) { errno = ECHILD; return -1; }
	HANDLE h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
	if (!h) { errno = ECHILD; return -1; }
	DWORD r = WaitForSingleObject(h, (options & WNOHANG) ? 0 : INFINITE);
	if (r == WAIT_TIMEOUT) { CloseHandle(h); return 0; }
	DWORD code = 0;
	GetExitCodeProcess(h, &code);
	CloseHandle(h);
	if (status)
		*status = (code > 128 && code < 128 + 64) ? (int)(code - 128) : (int)((code & 0xff) << 8);
	return pid;
}

ssize_t readlink(const char *path, char *buf, size_t size)
{
	wchar_t *w = path_to_w(path);
	if (!w) { errno = ENOMEM; return -1; }
	DWORD attr = GetFileAttributesW(w);
	if (attr == INVALID_FILE_ATTRIBUTES) { free(w); errno = ENOENT; return -1; }
	if (!(attr & FILE_ATTRIBUTE_REPARSE_POINT)) { free(w); errno = EINVAL; return -1; }
	HANDLE h = CreateFileW(w, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
	free(w);
	if (h == INVALID_HANDLE_VALUE) { errno = ENOENT; return -1; }
	wchar_t target[WN_PATH_MAX];
	DWORD n = GetFinalPathNameByHandleW(h, target, WN_PATH_MAX, FILE_NAME_NORMALIZED);
	CloseHandle(h);
	if (!n || n >= WN_PATH_MAX) { errno = ENAMETOOLONG; return -1; }
	const wchar_t *t = target;
	if (!wcsncmp(t, L"\\\\?\\", 4)) t += 4;
	char *u = w_to_u8(t);
	if (!u) { errno = ENOMEM; return -1; }
	size_t len = strlen(u);
	if (len > size) len = size; // readlink does not terminate the string
	memcpy(buf, u, len);
	free(u);
	return (ssize_t)len;
}

int symlink(const char *target, const char *path)
{
	wchar_t *wt = path_to_w(target), *wp = path_to_w(path);
	BOOL ok = FALSE;
	if (wt && wp)
	{
		DWORD attr = GetFileAttributesW(wt);
		DWORD flags = 0x2; // SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE (developer mode)
		if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) flags |= SYMBOLIC_LINK_FLAG_DIRECTORY;
		ok = CreateSymbolicLinkW(wp, wt, flags);
		if (!ok && GetLastError() == ERROR_INVALID_PARAMETER) ok = CreateSymbolicLinkW(wp, wt, flags & ~0x2);
	}
	free(wt); free(wp);
	if (!ok) { errno = GetLastError() == ERROR_PRIVILEGE_NOT_HELD ? EPERM : EACCES; return -1; }
	return 0;
}

int link(const char *target, const char *path)
{
	wchar_t *wt = path_to_w(target), *wp = path_to_w(path);
	BOOL ok = wt && wp && CreateHardLinkW(wp, wt, NULL);
	free(wt); free(wp);
	if (!ok) { errno = GetLastError() == ERROR_ALREADY_EXISTS ? EEXIST : EACCES; return -1; }
	return 0;
}

int linkat(int dirfd1, const char *target, int dirfd2, const char *path, int flags)
{
	(void)flags;
	if (dirfd1 != AT_FDCWD || dirfd2 != AT_FDCWD) { errno = ENOSYS; return -1; }
	return link(target, path);
}

// ---- glob: the last path component may hold * and ? (FindFirstFileW); directories in the pattern are literal

static int glob_cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

int glob(const char *pattern, int flags, int (*errfunc)(const char *epath, int eerrno), glob_t *pglob)
{
	(void)errfunc;
	if (!(flags & GLOB_DOOFFS)) pglob->gl_offs = 0; // the caller's glob_t is not initialised otherwise
	size_t offs = pglob->gl_offs;
	if (!(flags & GLOB_APPEND)) { pglob->gl_pathc = 0; pglob->gl_pathv = NULL; }
	const char *slash = NULL;
	for (const char *p = pattern; *p; p++) if (*p == '/' || *p == '\\') slash = p;
	size_t dirlen = slash ? (size_t)(slash - pattern + 1) : 0;
	wchar_t *w = path_to_w(pattern);
	if (!w) return GLOB_NOSPACE;
	size_t cap = pglob->gl_pathc + 16, count = pglob->gl_pathc;
	char **v = realloc(pglob->gl_pathv, (offs + cap + 1) * sizeof(char *));
	if (!v) { free(w); return GLOB_NOSPACE; }
	if (!pglob->gl_pathv) for (size_t i = 0; i < offs; i++) v[i] = NULL;
	WIN32_FIND_DATAW fd;
	HANDLE h = FindFirstFileExW(w, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, 0);
	free(w);
	if (h != INVALID_HANDLE_VALUE)
	{
		do
		{
			if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
			char *name = w_to_u8(fd.cFileName);
			if (!name) continue;
			bool mark = (flags & GLOB_MARK) && (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY);
			char *full = malloc(dirlen + strlen(name) + 2);
			if (!full) { free(name); break; }
			memcpy(full, pattern, dirlen);
			strcpy(full + dirlen, name);
			if (mark) strcat(full, "/");
			free(name);
			if (count + 1 > cap)
			{
				cap *= 2;
				char **nv = realloc(v, (offs + cap + 1) * sizeof(char *));
				if (!nv) { free(full); break; }
				v = nv;
			}
			v[offs + count++] = full;
		} while (FindNextFileW(h, &fd));
		FindClose(h);
	}
	else if ((flags & GLOB_ERR) && GetLastError() != ERROR_FILE_NOT_FOUND && GetLastError() != ERROR_PATH_NOT_FOUND)
	{
		pglob->gl_pathv = v; v[offs + count] = NULL;
		return GLOB_ABORTED;
	}
	if (count == pglob->gl_pathc && (flags & GLOB_NOCHECK))
		v[offs + count++] = strdup(pattern);
	if (!(flags & GLOB_NOSORT)) qsort(v + offs + pglob->gl_pathc, count - pglob->gl_pathc, sizeof(char *), glob_cmp);
	v[offs + count] = NULL;
	pglob->gl_pathv = v;
	bool none = count == pglob->gl_pathc;
	pglob->gl_pathc = count;
	return none ? GLOB_NOMATCH : 0;
}

void globfree(glob_t *pglob)
{
	if (!pglob || !pglob->gl_pathv) return;
	for (size_t i = 0; i < pglob->gl_pathc; i++) free(pglob->gl_pathv[pglob->gl_offs + i]);
	free(pglob->gl_pathv);
	pglob->gl_pathv = NULL;
	pglob->gl_pathc = 0;
}

// ---- terminal over the console. raw mode = virtual terminal input (arrows arrive as ESC [ A) and output.

static bool g_console_raw;

static HANDLE console_of(int fd, DWORD *mode)
{
	HANDLE h = (HANDLE)_get_osfhandle(fd);
	if (h == INVALID_HANDLE_VALUE || !GetConsoleMode(h, mode)) return NULL;
	return h;
}

int tcgetattr(int fd, struct termios *t)
{
	DWORD mode;
	if (!console_of(fd, &mode)) { errno = ENOTTY; return -1; }
	memset(t, 0, sizeof(*t));
	t->c_iflag = BRKINT | ICRNL | IXON;
	t->c_oflag = OPOST;
	t->c_cflag = CS8;
	if (mode & ENABLE_LINE_INPUT) t->c_lflag |= ICANON | IEXTEN;
	if (mode & ENABLE_ECHO_INPUT) t->c_lflag |= ECHO;
	if (mode & ENABLE_PROCESSED_INPUT) t->c_lflag |= ISIG;
	t->c_cc[VMIN] = 1;
	return 0;
}

int tcsetattr(int fd, int action, const struct termios *t)
{
	(void)action;
	DWORD mode;
	HANDLE h = console_of(fd, &mode);
	if (!h) { errno = ENOTTY; return -1; }
	DWORD want = mode & ~(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT | ENABLE_VIRTUAL_TERMINAL_INPUT);
	if (t->c_lflag & ICANON) want |= ENABLE_LINE_INPUT;
	if (t->c_lflag & ECHO) want |= ENABLE_ECHO_INPUT;
	if (t->c_lflag & ISIG) want |= ENABLE_PROCESSED_INPUT;
	g_console_raw = !(t->c_lflag & ICANON);
	if (g_console_raw) want |= ENABLE_VIRTUAL_TERMINAL_INPUT;
	if (!SetConsoleMode(h, want)) { errno = EINVAL; return -1; }
	DWORD omode;
	HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
	if (out && out != INVALID_HANDLE_VALUE && GetConsoleMode(out, &omode))
		SetConsoleMode(out, omode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
	return 0;
}

int tcdrain(int fd)
{
	DWORD mode;
	if (console_of(fd, &mode)) return 0; // what is written to the console is on the screen
	errno = ENOTTY;
	return -1;
}

int tcflush(int fd, int queue)
{
	DWORD mode;
	HANDLE h = console_of(fd, &mode);
	if (!h) { errno = ENOTTY; return -1; }
	if (queue != TCOFLUSH) FlushConsoleInputBuffer(h); // refused for the screen: nothing to drop there
	return 0;
}

int tcflow(int fd, int action) { (void)fd; (void)action; errno = ENOSYS; return -1; }
int tcsendbreak(int fd, int duration) { (void)fd; (void)duration; errno = ENOSYS; return -1; }

int ioctl(int fd, unsigned long request, ...)
{
	(void)fd;
	if (request != TIOCGWINSZ) { errno = ENOSYS; return -1; }
	va_list ap;
	va_start(ap, request);
	struct winsize *ws = va_arg(ap, struct winsize *);
	va_end(ap);
	CONSOLE_SCREEN_BUFFER_INFO info;
	if (!GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &info)) { errno = ENOTTY; return -1; }
	memset(ws, 0, sizeof(*ws));
	ws->ws_col = (unsigned short)(info.srWindow.Right - info.srWindow.Left + 1);
	ws->ws_row = (unsigned short)(info.srWindow.Bottom - info.srWindow.Top + 1);
	return 0;
}

// raw console reads: ReadConsoleW, then utf-8 handed out byte by byte (linenoise reads one byte at a time)
ssize_t wn_read(int fd, void *buf, size_t count)
{
	static char pending[64];
	static size_t pending_len, pending_pos;
	DWORD mode;
	HANDLE h;
	if (!g_console_raw || !count || !(h = console_of(fd, &mode)))
		return _read(fd, buf, (unsigned int)(count > INT_MAX ? INT_MAX : count));
	if (pending_pos >= pending_len)
	{
		wchar_t w[16];
		DWORD got = 0;
		if (!ReadConsoleW(h, w, 15, &got, NULL)) { errno = EIO; return -1; }
		if (!got) return 0;
		int n = WideCharToMultiByte(CP_UTF8, 0, w, (int)got, pending, sizeof(pending), NULL, NULL);
		if (n <= 0) { errno = EIO; return -1; }
		pending_len = (size_t)n;
		pending_pos = 0;
	}
	size_t take = pending_len - pending_pos;
	if (take > count) take = count;
	memcpy(buf, pending + pending_pos, take);
	pending_pos += take;
	return (ssize_t)take;
}

int wn_socket(int domain, int type, int protocol)
{
	(void)protocol;
	if (type != SOCK_DGRAM || (domain != AF_INET && domain != AF_INET6))
	{
		errno = EAFNOSUPPORT;
		return -1;
	}
	for (int i = 0; i < WN_SOCK_MAX; i++)
		if (!wn_socks[i].used)
		{
			memset(&wn_socks[i], 0, sizeof(wn_socks[i]));
			wn_socks[i].used = true;
			wn_socks[i].family = domain;
			return WN_SOCK_BASE + i;
		}
	errno = EMFILE;
	return -1;
}
static int sock_idx(int fd)
{
	int i = fd - WN_SOCK_BASE;
	return (i >= 0 && i < WN_SOCK_MAX && wn_socks[i].used) ? i : -1;
}
int wn_connect(int fd, const void *addr, int addrlen)
{
	int i = sock_idx(fd);
	if (i < 0 || addrlen <= 0 || addrlen > (int)sizeof(wn_socks[i].peer))
	{
		errno = EBADF;
		return -1;
	}
	memcpy(&wn_socks[i].peer, addr, addrlen);
	wn_socks[i].peerlen = addrlen;
	return 0;
}
int wn_getsockname(int fd, void *addr, int *addrlen)
{
	int i = sock_idx(fd), r = -1;
	if (i < 0 || !wn_socks[i].peerlen)
	{
		errno = EBADF;
		return -1;
	}
	SOCKET s = WSASocketW(wn_socks[i].family, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, 0);
	if (s == INVALID_SOCKET)
	{
		errno = EAFNOSUPPORT;
		return -1;
	}
	if (!connect(s, (const struct sockaddr*)&wn_socks[i].peer, wn_socks[i].peerlen) && !getsockname(s, (struct sockaddr*)addr, addrlen))
		r = 0;
	else
		errno = ENETUNREACH;
	closesocket(s);
	return r;
}
int wn_getsockopt(int fd, int level, int optname, void *optval, int *optlen)
{
	(void)fd; (void)level; (void)optname; (void)optval; (void)optlen;
	errno = ENOSYS;
	return -1;
}
int wn_setsockopt(int fd, int level, int optname, const void *optval, int optlen)
{
	(void)fd; (void)level; (void)optname; (void)optval; (void)optlen;
	errno = ENOSYS;
	return -1;
}
int wn_close(int fd)
{
	int i = sock_idx(fd);
	if (i >= 0)
	{
		wn_socks[i].used = false;
		return 0;
	}
	return _close(fd);
}
const char *wn_inet_ntop(int af, const void *src, char *dst, size_t size)
{
	return inet_ntop(af, (PVOID)src, dst, size);
}
int wn_inet_pton(int af, const char *src, void *dst)
{
	return inet_pton(af, src, dst);
}

// ---------------------------------------------------------------- crash record
// Windows writes "faulting module: unknown" for code that LuaJIT made at run time, and nothing else (users' reports
// 22.0.1.55-95, about one person per version). one line says what the address is, the next ones who was calling

static LPTOP_LEVEL_EXCEPTION_FILTER crash_next;
static size_t crash_place(char *buf, size_t size, uintptr_t p)
{
	MEMORY_BASIC_INFORMATION mi;
	char path[MAX_PATH], *name;
	if (!VirtualQuery((void*)p, &mi, sizeof(mi))) return snprintf(buf, size, "%p (no such memory)", (void*)p);
	if (mi.Type == MEM_IMAGE && GetModuleFileNameA((HMODULE)mi.AllocationBase, path, sizeof(path)))
	{
		name = strrchr(path, '\\');
		return snprintf(buf, size, "%s+0x%llx", name ? name + 1 : path, (unsigned long long)(p - (uintptr_t)mi.AllocationBase));
	}
	return snprintf(buf, size, "%p (no module, base+0x%llx, region 0x%llx, state 0x%lx, protect 0x%lx, was 0x%lx)", (void*)p,
		(unsigned long long)(p - (uintptr_t)mi.AllocationBase), (unsigned long long)mi.RegionSize, (unsigned long)mi.State,
		(unsigned long)mi.Protect, (unsigned long)mi.AllocationProtect);
}
static LONG WINAPI crash_filter(EXCEPTION_POINTERS *ep)
{
	static volatile LONG once;
	const EXCEPTION_RECORD *er = ep->ExceptionRecord;
	const CONTEXT *cx = ep->ContextRecord;
	char at[400], line[1400];
	int n;
	DWORD done;
	SIZE_T got = 0;
	HANDLE out = GetStdHandle(STD_ERROR_HANDLE);
	if (InterlockedExchange(&once, 1)) return EXCEPTION_CONTINUE_SEARCH;
#ifdef _WIN64
	const uintptr_t *sp = (const uintptr_t*)cx->Rsp;
#else
	const uintptr_t *sp = (const uintptr_t*)cx->Esp;
#endif
	crash_place(at, sizeof(at), (uintptr_t)er->ExceptionAddress);
	n = snprintf(line, sizeof(line), "CRASH 0x%lx at %s", (unsigned long)er->ExceptionCode, at);
	if (er->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && er->NumberParameters >= 2)
	{
		crash_place(at, sizeof(at), (uintptr_t)er->ExceptionInformation[1]);
		n += snprintf(line + n, sizeof(line) - n, "; %s %s",
			er->ExceptionInformation[0] == 8 ? "executing" : er->ExceptionInformation[0] ? "writing" : "reading", at);
	}
	n += snprintf(line + n, sizeof(line) - n, "\n");
	WriteFile(out, line, n, &done, NULL);

	unsigned char code[48];
	if (ReadProcessMemory(GetCurrentProcess(), (const char*)er->ExceptionAddress - 16, code, sizeof(code), &got) && got == sizeof(code))
	{
		n = snprintf(line, sizeof(line), "CRASH bytes from -16:");
		for (size_t i = 0; i < sizeof(code); i++) n += snprintf(line + n, sizeof(line) - n, "%s%02x", i == 16 ? " | " : " ", code[i]);
		n += snprintf(line + n, sizeof(line) - n, "\n");
		WriteFile(out, line, n, &done, NULL);
	}
#ifdef _WIN64
	n = snprintf(line, sizeof(line), "CRASH registers: ax %llx bx %llx cx %llx dx %llx si %llx di %llx bp %llx sp %llx r8 %llx r9 %llx r10 %llx r11 %llx r12 %llx r13 %llx r14 %llx r15 %llx\n",
		cx->Rax, cx->Rbx, cx->Rcx, cx->Rdx, cx->Rsi, cx->Rdi, cx->Rbp, cx->Rsp, cx->R8, cx->R9, cx->R10, cx->R11, cx->R12, cx->R13, cx->R14, cx->R15);
	WriteFile(out, line, n, &done, NULL);
#endif
	/* what looks like a return address in our own exe or in code without a module, nearest first */
	n = snprintf(line, sizeof(line), "CRASH callers:");
	uintptr_t exe = (uintptr_t)GetModuleHandleW(NULL);
	for (int i = 0, found = 0; i < 1024 && found < 16 && n < (int)sizeof(line) - 60; i++)
	{
		uintptr_t v;
		MEMORY_BASIC_INFORMATION mi;
		if (!ReadProcessMemory(GetCurrentProcess(), sp + i, &v, sizeof(v), &got)) break;
		if (v < 0x10000 || !VirtualQuery((void*)v, &mi, sizeof(mi)) || !(mi.Protect & 0xf0)) continue;
		if ((uintptr_t)mi.AllocationBase == exe) n += snprintf(line + n, sizeof(line) - n, " exe+0x%llx", (unsigned long long)(v - exe));
		else if (mi.Type != MEM_IMAGE) n += snprintf(line + n, sizeof(line) - n, " jit+0x%llx", (unsigned long long)(v - (uintptr_t)mi.AllocationBase));
		else continue;
		found++;
	}
	n += snprintf(line + n, sizeof(line) - n, "\n");
	WriteFile(out, line, n, &done, NULL);
	return crash_next ? crash_next(ep) : EXCEPTION_CONTINUE_SEARCH;
}

// ---------------------------------------------------------------- entry point

int main(void)
{
	crash_next = SetUnhandledExceptionFilter(crash_filter);
	/* after a stack overflow (0xC00000FD, one person of a version) Windows leaves one page: too little for the crash record */
	ULONG spare = 32768;
	SetThreadStackGuarantee(&spare);
	struct wn_arg_vec av = { NULL, 0, 0 };
	char *cmdline = w_to_u8(GetCommandLineW());
	if (!cmdline || !wn_cl_parse(cmdline, &av, 0) || av.c < 1) return 1;
	free(cmdline);
	int argc = av.c;
	char **argv = av.v;

	/* a test of the crash record (tests on Windows): 1 = a jump into data, 2 = a write to nowhere */
	const char *ct = getenv("WINWS2_CRASH_TEST");
	if (ct && *ct == '1') ((void(*)(void))(uintptr_t)calloc(1, 64))();
	if (ct && *ct == '2') *(volatile int*)16 = 1;
	if (argc >= 2 && !strncmp(argv[1], "--wn-signal=", 12)) return ctl_send(argv[1] + 12);

	// "$file", and "@file" that was not expanded above, are read by upstream code into a 16K buffer.
	// longer file is silently cut there. read the whole file here, with the same word splitting rules.
	if (argc >= 2 && (argv[1][0] == '@' || argv[1][0] == '$') && argv[1][1])
	{
		char *text = wn_cl_read_file(argv[1] + 1, "");
		if (text)
		{
			wordexp_t we;
			for (char *p = text; *p; p++) if (*p == '\n' || *p == '\r' || *p == '\t') *p = ' ';
			if (wordexp(text, &we, WRDE_NOCMD))
			{
				fprintf(stderr, "failed to split command line options from file '%s'\n", argv[1] + 1);
				return 1;
			}
			free(text);
			struct wn_arg_vec nv = { NULL, 0, 0 };
			if (!wn_av_add(&nv, argv[0])) return 1;
			for (size_t i = 0; i < we.we_wordc; i++)
				if (!wn_av_add(&nv, we.we_wordv[i])) return 1;
			argc = nv.c;
			argv = nv.v;
		}
	}

	// cygwin always passes full path of the executable. EXEDIR depends on it
	wchar_t *wexe = (wchar_t*)malloc(WN_PATH_MAX * sizeof(wchar_t));
	if (wexe)
	{
		DWORD n = GetModuleFileNameW(NULL, wexe, WN_PATH_MAX);
		char *exe = (n && n < WN_PATH_MAX) ? w_to_posix(wexe) : NULL;
		if (exe) argv[0] = exe;
		free(wexe);
	}

	// no line end translation, like in cygwin
	_fmode = _O_BINARY;
	_setmode(_fileno(stdout), _O_BINARY);
	_setmode(_fileno(stderr), _O_BINARY);
	// all text inside is utf-8
	SetConsoleOutputCP(CP_UTF8);

	WSADATA wsa;
	WSAStartup(MAKEWORD(2, 2), &wsa);

	// every packet of the computer passes one thread of this process: while it waits for the processor, all sites stand.
	// with the normal priority they stood up to 11 s on a computer loaded to 100 % (2026-12-22). the engine needs little
	// processor time (about 1 % of 8 cores), so the other programs do not feel it. WINWS2_NORMAL_PRIORITY=1 turns it off
	if (!getenv("WINWS2_NORMAL_PRIORITY")) SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);

	return wn_main(argc, argv);
}
