// winnative: only the terminal size query linenoise needs (compat.c)
#pragma once
struct winsize { unsigned short ws_row, ws_col, ws_xpixel, ws_ypixel; };
#define TIOCGWINSZ 0x5413
int ioctl(int fd, unsigned long request, ...);
