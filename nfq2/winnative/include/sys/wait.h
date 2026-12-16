// winnative: waitpid over process handles (compat.c). Exit status is kept as exit code << 8, so the usual
// macros work; a process ended by kill() exits with 128 + signal and is reported as signalled.
#pragma once
#define WNOHANG   1
#define WUNTRACED 2
#define WIFEXITED(s)   (((s) & 0x7f) == 0)
#define WEXITSTATUS(s) (((s) >> 8) & 0xff)
#define WIFSIGNALED(s) (((s) & 0x7f) != 0 && ((s) & 0x7f) != 0x7f)
#define WTERMSIG(s)    ((s) & 0x7f)
#define WIFSTOPPED(s)  (((s) & 0xff) == 0x7f)
#define WSTOPSIG(s)    WEXITSTATUS(s)
pid_t waitpid(pid_t pid, int *status, int options);
