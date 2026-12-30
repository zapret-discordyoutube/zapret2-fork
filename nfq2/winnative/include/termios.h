// winnative: termios over the Windows console (compat.c). Raw mode switches the console to virtual terminal
// input/output, so linenoise reads arrow keys as ESC [ A and draws with the usual escape sequences.
#pragma once
typedef unsigned int tcflag_t;
typedef unsigned char cc_t;
typedef unsigned int speed_t;
#define NCCS 32
struct termios
{
	tcflag_t c_iflag, c_oflag, c_cflag, c_lflag;
	cc_t c_cc[NCCS];
};
#define BRKINT 0000002
#define INPCK  0000020
#define ISTRIP 0000040
#define ICRNL  0000400
#define IXON   0002000
#define OPOST  0000001
#define CS8    0000060
#define ISIG   0000001
#define ICANON 0000002
#define ECHO   0000010
#define IEXTEN 0100000
#define VTIME 5
#define VMIN  6
#define TCSANOW   0
#define TCSADRAIN 1
#define TCSAFLUSH 2
#define TCIFLUSH  0
#define TCOFLUSH  1
#define TCIOFLUSH 2
#define TCOOFF 0
#define TCOON  1
#define TCIOFF 2
#define TCION  3
// the console has no line speed: it is always the one usual for terminals
#define B0     0
#define B38400 0000017
static inline speed_t cfgetispeed(const struct termios *t) { (void)t; return B38400; }
static inline speed_t cfgetospeed(const struct termios *t) { (void)t; return B38400; }
static inline int cfsetispeed(struct termios *t, speed_t speed) { (void)t; (void)speed; return 0; }
static inline int cfsetospeed(struct termios *t, speed_t speed) { (void)t; (void)speed; return 0; }
int tcdrain(int fd);
int tcflow(int fd, int action);
int tcflush(int fd, int queue);
int tcsendbreak(int fd, int duration);
int tcgetattr(int fd, struct termios *t);
int tcsetattr(int fd, int action, const struct termios *t);
