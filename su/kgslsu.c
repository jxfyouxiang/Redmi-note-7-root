/*
 * kgslsu.c - a small "su" gateway for the KGSL (CVE-2021-1905) temporary root.
 *
 * Two personalities in one static aarch64 binary:
 *
 *   kgslsu --daemon            root-side daemon (started from the root worker)
 *   su [-c CMD] [-s SHELL]     client (copy/symlink the binary as "su")
 *   kgslsu --allow UID         append UID to /data/local/tmp/kgslsu.allow (run as root)
 *   kgslsu --list              list allowlist
 *
 * Protocol (AF_UNIX, /data/local/tmp/kgslsu.sock, mode 0666):
 *
 *   client -> server:
 *     struct req_hdr { magic, version, flags, cmd_len, shell_len, rows, cols }
 *     cmd bytes, shell bytes
 *     frames: FR_DATA(stdin) / FR_EOF / FR_WINCH
 *   server -> client:
 *     frames: FR_DATA(stdout+stderr) / FR_EXIT(int32 code) / FR_ERR(message)
 *
 * Authorization is per calling UID (SO_PEERCRED).  UID 0 is always allowed;
 * other UIDs are looked up in /data/local/tmp/kgslsu.allow.  If missing, the
 * daemon writes /data/local/tmp/kgslsu/req.<token> and runs
 *   am start -n com.kgslsu.manager/.PromptActivity --es token <token>
 * then waits for /data/local/tmp/kgslsu/ans.<token> (must be owned by the
 * manager UID from /data/local/tmp/kgslsu.conf, if configured).  Default on
 * timeout is DENY.  allow+remember appends the UID to the allowlist.
 *
 * Build: NDK r27c, -O2 -g0 -Wall -Wextra -Werror -static
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define KSU_VERSION "1.0"
#define KSU_MAGIC 0x4B47534Cu /* "KGSL" */
#define KSU_PROTO 1u
#define KSU_FLAG_PTY 1u
#define KSU_FLAG_LOGIN 2u

#define KSU_SOCK "/data/local/tmp/kgslsu.sock"
#define KSU_DIR "/data/local/tmp/kgslsu"
#define KSU_CONF "/data/local/tmp/kgslsu.conf"
#define KSU_ALLOW "/data/local/tmp/kgslsu.allow"
#define KSU_PROMPT_LOCK KSU_DIR "/prompt.lock"
#define KSU_MANAGER_PKG "com.kgslsu.manager"
#define KSU_MANAGER_ACT "com.kgslsu.manager/.PromptActivity"

#define MAX_CMD 16000u
#define MAX_SHELL 512u
#define MAX_FRAME (1u << 20)

enum frame_type {
	FR_DATA = 1,
	FR_EOF = 2,
	FR_WINCH = 3,
	FR_EXIT = 4,
	FR_ERR = 5
};

struct req_hdr {
	uint32_t magic, version, flags;
	uint32_t cmd_len, shell_len;
	uint32_t rows, cols;
};

struct frame_hdr {
	uint32_t type, len;
};

struct g_conf {
	int manager_uid; /* -1 = not configured */
	int timeout_sec;
};

static void klog(const char *fmt, ...)
{
	char b[1024];
	va_list ap;
	int n;

	n = snprintf(b, sizeof(b), "[kgslsu %d] ", (int)getpid());
	if (n < 0)
		n = 0;
	va_start(ap, fmt);
	vsnprintf(b + n, sizeof(b) - (size_t)n, fmt, ap);
	va_end(ap);
	dprintf(2, "%s\n", b);
}

static int write_all(int fd, const void *buf, size_t n)
{
	const char *p = (const char *)buf;

	while (n > 0) {
		ssize_t w = write(fd, p, n);

		if (w < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (w == 0)
			return -1;
		p += w;
		n -= (size_t)w;
	}
	return 0;
}

/* 0 = ok, -1 = error/EOF */
static int read_full(int fd, void *buf, size_t n)
{
	char *p = (char *)buf;

	while (n > 0) {
		ssize_t r = read(fd, p, n);

		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (r == 0)
			return -1;
		p += r;
		n -= (size_t)r;
	}
	return 0;
}

static int send_frame(int fd, uint32_t type, const void *data, uint32_t len)
{
	struct frame_hdr h;

	h.type = type;
	h.len = len;
	if (write_all(fd, &h, sizeof(h)) != 0)
		return -1;
	if (len > 0 && data != NULL && write_all(fd, data, len) != 0)
		return -1;
	return 0;
}

/* caller frees *data (NULL when len == 0) */
static int recv_frame(int fd, uint32_t *type, unsigned char **data, uint32_t *len)
{
	struct frame_hdr h;
	unsigned char *b = NULL;

	if (read_full(fd, &h, sizeof(h)) != 0)
		return -1;
	if (h.len > MAX_FRAME)
		return -1;
	if (h.len > 0) {
		b = malloc(h.len);
		if (b == NULL)
			return -1;
		if (read_full(fd, b, h.len) != 0) {
			free(b);
			return -1;
		}
	}
	*type = h.type;
	*data = b;
	*len = h.len;
	return 0;
}

static int64_t mono_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void load_conf(struct g_conf *c)
{
	FILE *f;
	char line[512];

	c->manager_uid = -1;
	c->timeout_sec = 30;
	f = fopen(KSU_CONF, "r");
	if (f == NULL)
		return;
	while (fgets(line, sizeof(line), f) != NULL) {
		int v;

		if (sscanf(line, "manager_uid=%d", &v) == 1 && v > 0)
			c->manager_uid = v;
		else if (sscanf(line, "timeout=%d", &v) == 1 && v >= 0 && v <= 600)
			c->timeout_sec = v;
	}
	fclose(f);
}

static int is_allowed(uid_t uid)
{
	FILE *f;
	char line[256];

	if (uid == 0)
		return 1;
	f = fopen(KSU_ALLOW, "r");
	if (f == NULL)
		return 0;
	while (fgets(line, sizeof(line), f) != NULL) {
		char *p = line;
		char *end;
		unsigned long v;

		while (*p == ' ' || *p == '\t')
			p++;
		if (*p == '#' || *p == '\n' || *p == '\0')
			continue;
		v = strtoul(p, &end, 10);
		if (end != p && v == (unsigned long)uid) {
			fclose(f);
			return 1;
		}
	}
	fclose(f);
	return 0;
}

static int append_allow(uid_t uid)
{
	int fd, i;
	char buf[8192];
	ssize_t n;

	if (uid == 0)
		return 0;
	fd = open(KSU_ALLOW, O_RDWR | O_CREAT, 0600);
	if (fd < 0) {
		klog("open(%s): %s", KSU_ALLOW, strerror(errno));
		return -1;
	}
	if (flock(fd, LOCK_EX) != 0) {
		close(fd);
		return -1;
	}
	n = pread(fd, buf, sizeof(buf) - 1, 0);
	if (n < 0)
		n = 0;
	buf[n] = 0;
	for (i = 0; i < n;) {
		char *e = memchr(buf + i, '\n', (size_t)(n - i));
		size_t l = e ? (size_t)(e - (buf + i)) : (size_t)(n - i);
		char tmp[64];
		unsigned long v;
		char *end;

		if (l >= sizeof(tmp))
			l = sizeof(tmp) - 1;
		memcpy(tmp, buf + i, l);
		tmp[l] = 0;
		v = strtoul(tmp, &end, 10);
		if (end != tmp && v == (unsigned long)uid) {
			flock(fd, LOCK_UN);
			close(fd);
			return 0; /* already there */
		}
		i = e ? (int)(e - buf) + 1 : n;
	}
	if (lseek(fd, 0, SEEK_END) < 0) {
		flock(fd, LOCK_UN);
		close(fd);
		return -1;
	}
	{
		char out[32];
		int l = snprintf(out, sizeof(out), "%u\n", (unsigned)uid);
		int rc = write_all(fd, out, (size_t)l);
		(void)fchmod(fd, 0600);
		flock(fd, LOCK_UN);
		close(fd);
		return rc;
	}
}

static void sanitize_line(char *s)
{
	for (; *s; s++) {
		if (*s == '\n' || *s == '\r' || *s == '\t')
			*s = ' ';
	}
}

static void get_cmdline(pid_t pid, char *out, size_t outsz)
{
	char path[64];
	int fd;
	ssize_t n;

	out[0] = 0;
	if (pid <= 0)
		return;
	snprintf(path, sizeof(path), "/proc/%d/cmdline", (int)pid);
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return;
	n = read(fd, out, outsz - 1);
	close(fd);
	if (n < 0)
		n = 0;
	out[n] = 0;
	/* argv[0]\0argv[1]\0 -> argv[0] argv[1] */
	{
		ssize_t i;
		for (i = 0; i < n - 1; i++) {
			if (out[i] == 0)
				out[i] = ' ';
		}
	}
	sanitize_line(out);
	while (out[0] == ' ')
		memmove(out, out + 1, strlen(out));
}

static pid_t get_ppid(pid_t pid)
{
	char path[64];
	FILE *f;
	char line[256];
	pid_t ppid = -1;

	snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
	f = fopen(path, "r");
	if (f == NULL)
		return -1;
	while (fgets(line, sizeof(line), f) != NULL) {
		if (strncmp(line, "PPid:", 5) == 0) {
			ppid = (pid_t)atoi(line + 5);
			break;
		}
	}
	fclose(f);
	return ppid;
}

static void uid_to_package(uid_t uid, char *out, size_t outsz)
{
	FILE *f;
	char line[512];
	char name[256];
	unsigned long u;

	out[0] = 0;
	if (uid == 0) {
		snprintf(out, outsz, "(root)");
		return;
	}
	f = fopen("/data/system/packages.list", "r");
	if (f == NULL) {
		snprintf(out, outsz, "(unknown)");
		return;
	}
	while (fgets(line, sizeof(line), f) != NULL) {
		if (sscanf(line, "%255s %lu", name, &u) == 2 && u == (unsigned long)uid) {
			snprintf(out, outsz, "%s", name);
			fclose(f);
			return;
		}
	}
	fclose(f);
	snprintf(out, outsz, "(unknown)");
}

/* ---------------------------------------------------------------------- */
/* client                                                                  */
/* ---------------------------------------------------------------------- */

static void client_usage(void)
{
	printf("usage: su [-c CMD] [-s SHELL] [-] [-v]\n"
	       "       kgslsu -c CMD | kgslsu --daemon | kgslsu --allow UID | kgslsu --list\n"
	       "\n"
	       "kgslsu " KSU_VERSION " - su-compatible client for the KGSL temporary root.\n"
	       "The client talks to /data/local/tmp/kgslsu.sock (root side daemon).\n");
}

static volatile sig_atomic_t g_winch;

static void on_winch(int sig)
{
	(void)sig;
	g_winch = 1;
}

static int send_winch(int fd)
{
	struct winsize ws;
	uint16_t p[2];

	memset(&ws, 0, sizeof(ws));
	if (ioctl(0, TIOCGWINSZ, &ws) != 0 && ioctl(1, TIOCGWINSZ, &ws) != 0)
		return 0;
	p[0] = ws.ws_row;
	p[1] = ws.ws_col;
	return send_frame(fd, FR_WINCH, p, sizeof(p));
}

static int client_main(int argc, char **argv)
{
	const char *cmd = NULL;
	const char *shell = NULL;
	int login = 0;
	int i = 1;
	int fd;
	struct sockaddr_un sa;
	struct req_hdr h;
	int use_pty;
	struct termios saved;
	int raw = 0;
	int stdin_open = 1;
	int got_exit = 0;
	int exit_code = 1;
	char *joined = NULL;

	while (i < argc) {
		const char *a = argv[i];

		if (strcmp(a, "-c") == 0 && i + 1 < argc) {
			cmd = argv[++i];
			i++;
		} else if (strcmp(a, "-s") == 0 && i + 1 < argc) {
			shell = argv[++i];
			i++;
		} else if (strcmp(a, "--shell") == 0 && i + 1 < argc) {
			shell = argv[++i];
			i++;
		} else if (strcmp(a, "-") == 0 || strcmp(a, "-l") == 0 ||
			   strcmp(a, "--login") == 0) {
			login = 1;
			i++;
		} else if (strcmp(a, "-v") == 0 || strcmp(a, "--version") == 0) {
			printf("kgslsu version %s (KGSL CVE-2021-1905 temporary root)\n", KSU_VERSION);
			return 0;
		} else if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
			client_usage();
			return 0;
		} else if (strcmp(a, "--") == 0) {
			i++;
			break;
		} else if (a[0] == '-' && a[1] != '\0') {
			/* Unknown option: behave like su and stop parsing. */
			break;
		} else {
			break;
		}
	}
	if (cmd == NULL && i < argc) {
		size_t total = 1;
		int k;

		if (strcmp(argv[i], "0") == 0 && i + 1 < argc)
			i++; /* SuperSU style: su 0 cmd */
		for (k = i; k < argc; k++)
			total += strlen(argv[k]) + 1;
		joined = malloc(total);
		if (joined == NULL)
			return 1;
		joined[0] = 0;
		for (k = i; k < argc; k++) {
			if (k > i)
				strcat(joined, " ");
			strcat(joined, argv[k]);
		}
		cmd = joined;
	}
	if (cmd != NULL && strlen(cmd) > MAX_CMD) {
		fprintf(stderr, "kgslsu: command too long\n");
		free(joined);
		return 1;
	}
	if (shell != NULL && strlen(shell) > MAX_SHELL) {
		fprintf(stderr, "kgslsu: shell path too long\n");
		free(joined);
		return 1;
	}

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		perror("kgslsu: socket");
		free(joined);
		return 1;
	}
	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", KSU_SOCK);
	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
		if (errno == ENOENT || errno == ECONNREFUSED)
			fprintf(stderr, "kgslsu: root service is not running (%s)\n", KSU_SOCK);
		else
			fprintf(stderr, "kgslsu: connect %s: %s\n", KSU_SOCK, strerror(errno));
		close(fd);
		free(joined);
		return 1;
	}

	use_pty = isatty(0) && isatty(1);
	memset(&h, 0, sizeof(h));
	h.magic = KSU_MAGIC;
	h.version = KSU_PROTO;
	h.flags = (use_pty ? KSU_FLAG_PTY : 0u) | (login ? KSU_FLAG_LOGIN : 0u);
	h.cmd_len = cmd ? (uint32_t)strlen(cmd) : 0;
	h.shell_len = shell ? (uint32_t)strlen(shell) : 0;
	if (use_pty) {
		struct winsize ws;

		if (ioctl(0, TIOCGWINSZ, &ws) == 0 || ioctl(1, TIOCGWINSZ, &ws) == 0) {
			h.rows = ws.ws_row;
			h.cols = ws.ws_col;
		}
	}
	if (write_all(fd, &h, sizeof(h)) != 0 ||
	    (h.cmd_len && write_all(fd, cmd, h.cmd_len) != 0) ||
	    (h.shell_len && write_all(fd, shell, h.shell_len) != 0)) {
		fprintf(stderr, "kgslsu: write request: %s\n", strerror(errno));
		close(fd);
		free(joined);
		return 1;
	}
	free(joined);

	if (use_pty) {
		struct sigaction sact;

		memset(&sact, 0, sizeof(sact));
		sact.sa_handler = on_winch;
		sigaction(SIGWINCH, &sact, NULL);
		(void)send_winch(fd);
		if (tcgetattr(0, &saved) == 0) {
			struct termios t = saved;

			cfmakeraw(&t);
			if (tcsetattr(0, TCSANOW, &t) == 0)
				raw = 1;
		}
	}

	while (!got_exit) {
		struct pollfd pfd[2];
		int n = 0;

		if (g_winch && use_pty) {
			g_winch = 0;
			(void)send_winch(fd);
		}
		pfd[0].fd = fd;
		pfd[0].events = POLLIN;
		pfd[0].revents = 0;
		n = 1;
		if (stdin_open) {
			pfd[1].fd = 0;
			pfd[1].events = POLLIN;
			pfd[1].revents = 0;
			n = 2;
		}
		{
			int pr = poll(pfd, (nfds_t)n, 1000);

			if (pr < 0) {
				if (errno == EINTR)
					continue;
				break;
			}
			if (pr == 0)
				continue;
			if (pfd[0].revents & (POLLIN | POLLHUP | POLLERR)) {
				uint32_t type, len;
				unsigned char *data = NULL;

				if (recv_frame(fd, &type, &data, &len) != 0) {
					if (!got_exit)
						fprintf(stderr, "kgslsu: connection closed\n");
					break;
				}
				if (type == FR_DATA) {
					if (len > 0)
						(void)write_all(1, data, len);
				} else if (type == FR_EXIT) {
					if (len >= 4) {
						int32_t c;

						memcpy(&c, data, 4);
						exit_code = c;
						got_exit = 1;
					}
				} else if (type == FR_ERR) {
					if (len > 0)
						(void)write_all(2, data, len);
					if (len == 0 || data[len - 1] != '\n')
						(void)write_all(2, "\n", 1);
					exit_code = 1;
					got_exit = 1;
				}
				free(data);
				if (got_exit)
					break;
			}
			if (stdin_open && n == 2 && (pfd[1].revents & (POLLIN | POLLHUP | POLLERR))) {
				unsigned char buf[8192];
				ssize_t r = read(0, buf, sizeof(buf));

				if (r > 0) {
					(void)send_frame(fd, FR_DATA, buf, (uint32_t)r);
				} else if (r == 0 || (r < 0 && errno != EINTR)) {
					(void)send_frame(fd, FR_EOF, NULL, 0);
					stdin_open = 0;
				}
			}
		}
	}
	if (raw)
		(void)tcsetattr(0, TCSANOW, &saved);
	close(fd);
	if (!got_exit)
		exit_code = 1;
	return exit_code;
}

/* ---------------------------------------------------------------------- */
/* server                                                                  */
/* ---------------------------------------------------------------------- */

static int open_pty_pair(int *master_out, int *slave_out)
{
	int m, unlock = 0, ptn = -1;
	char sp[64];
	int s;

	m = open("/dev/ptmx", O_RDWR | O_NOCTTY);
	if (m < 0)
		return -1;
	if (ioctl(m, TIOCSPTLCK, &unlock) != 0) {
		close(m);
		return -1;
	}
	if (ioctl(m, TIOCGPTN, &ptn) != 0) {
		close(m);
		return -1;
	}
	snprintf(sp, sizeof(sp), "/dev/pts/%d", ptn);
	s = open(sp, O_RDWR | O_NOCTTY);
	if (s < 0) {
		close(m);
		return -1;
	}
	*master_out = m;
	*slave_out = s;
	return 0;
}

static int prompt_user(uid_t uid, pid_t pid, const char *shell, const char *cmd,
		       int lockfd)
{
	unsigned char rnd[16];
	char token[33];
	char reqp[256], ansp[256];
	char pkg[256], proc[400], desc[1400];
	char body[2500];
	int i, fd, allow = 0, remember = 0;
	int64_t deadline;
	struct g_conf cf;
	pid_t ap;
	int st;

	load_conf(&cf);
	if (cf.manager_uid < 0) {
		klog("manager_uid is not configured -> deny uid=%u", (unsigned)uid);
		return 0;
	}

	fd = open("/dev/urandom", O_RDONLY);
	if (fd < 0 || read_full(fd, rnd, sizeof(rnd)) != 0) {
		if (fd >= 0)
			close(fd);
		klog("urandom failed");
		return 0;
	}
	close(fd);
	for (i = 0; i < 16; i++)
		snprintf(token + i * 2, 3, "%02x", rnd[i]);
	token[32] = 0;

	uid_to_package(uid, pkg, sizeof(pkg));
	{
		pid_t ppid = get_ppid(pid);

		get_cmdline(ppid > 1 ? ppid : pid, proc, sizeof(proc));
		if (proc[0] == 0)
			snprintf(proc, sizeof(proc), "(unknown)");
	}
	if (cmd != NULL && cmd[0] != 0) {
		snprintf(desc, sizeof(desc), "%s", cmd);
		sanitize_line(desc);
	} else {
		snprintf(desc, sizeof(desc), "(interactive shell)");
	}
	snprintf(body, sizeof(body),
		 "uid=%u\npid=%d\npackage=%s\nprocess=%s\nshell=%s\ncommand=%s\n",
		 (unsigned)uid, (int)pid, pkg, proc, shell, desc);
	snprintf(reqp, sizeof(reqp), KSU_DIR "/req.%s", token);
	snprintf(ansp, sizeof(ansp), KSU_DIR "/ans.%s", token);
	fd = open(reqp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		klog("open(%s): %s", reqp, strerror(errno));
		return 0;
	}
	(void)write_all(fd, body, strlen(body));
	(void)fchmod(fd, 0644);
	close(fd);

	klog("ask uid=%u pid=%d pkg=%s -> token=%s", (unsigned)uid, (int)pid, pkg, token);
	ap = fork();
	if (ap == 0) {
		int dn = open("/dev/null", O_RDWR);

		if (dn >= 0) {
			dup2(dn, 0);
			dup2(dn, 1);
			dup2(dn, 2);
			if (dn > 2)
				close(dn);
		}
		execl("/system/bin/am", "am", "start", "-n", KSU_MANAGER_ACT,
		      "--es", "token", token, "-f", "0x10000000", (char *)NULL);
		_exit(127);
	}
	if (ap > 0) {
		while (waitpid(ap, &st, 0) < 0 && errno == EINTR)
			;
		klog("am start status=0x%x", (unsigned)st);
	}

	deadline = mono_ms() + (int64_t)cf.timeout_sec * 1000;
	for (;;) {
		struct stat stt;

		if (stat(ansp, &stt) == 0) {
			if ((uid_t)stt.st_uid != (uid_t)cf.manager_uid) {
				/* not from our manager app -> ignore */
			} else {
				char ab[512];
				int afd = open(ansp, O_RDONLY);
				ssize_t n = -1;

				if (afd >= 0) {
					n = read(afd, ab, sizeof(ab) - 1);
					close(afd);
				}
				if (n > 0) {
					ab[n] = 0;
					if (strncmp(ab, "allow", 5) == 0)
						allow = 1;
					if (strstr(ab, "remember=1") != NULL)
						remember = 1;
					klog("answer: %s (remember=%d)", allow ? "allow" : "deny", remember);
					break;
				}
			}
		}
		if (mono_ms() >= deadline) {
			klog("timeout waiting for answer (uid=%u)", (unsigned)uid);
			break;
		}
		usleep(50000);
	}
	unlink(reqp);
	unlink(ansp);
	if (allow && remember) {
		if (append_allow(uid) == 0)
			klog("remembered uid=%u", (unsigned)uid);
	}
	(void)lockfd;
	return allow;
}

static int run_shell(int cfd, const struct req_hdr *h, const char *cmd, const char *shell)
{
	int use_pty = (h->flags & KSU_FLAG_PTY) != 0;
	int master = -1, slave = -1;
	int pin[2] = { -1, -1 };
	int pout[2] = { -1, -1 };
	pid_t pid;
	int to_child, from_child;
	int child_eof = 0, client_gone = 0;
	int wst = 0;
	int32_t code = 1;

	if (use_pty) {
		if (open_pty_pair(&master, &slave) != 0) {
			klog("open pty failed: %s", strerror(errno));
			(void)send_frame(cfd, FR_ERR, "kgslsu: cannot allocate pty", strlen("kgslsu: cannot allocate pty"));
			return -1;
		}
		if (h->rows > 0 && h->cols > 0) {
			struct winsize ws;

			memset(&ws, 0, sizeof(ws));
			ws.ws_row = (unsigned short)h->rows;
			ws.ws_col = (unsigned short)h->cols;
			(void)ioctl(master, TIOCSWINSZ, &ws);
		}
	} else {
		if (pipe(pin) != 0 || pipe(pout) != 0) {
			klog("pipe failed: %s", strerror(errno));
			(void)send_frame(cfd, FR_ERR, "kgslsu: pipe failed", strlen("kgslsu: pipe failed"));
			return -1;
		}
	}

	pid = fork();
	if (pid < 0) {
		klog("fork failed: %s", strerror(errno));
		return -1;
	}
	if (pid == 0) {
		const char *base = strrchr(shell, '/');
		char *oldpath;
		char newpath[1024];

		base = base ? base + 1 : shell;
		(void)setsid();
		if (use_pty) {
			(void)ioctl(slave, TIOCSCTTY, 0);
			dup2(slave, 0);
			dup2(slave, 1);
			dup2(slave, 2);
			if (slave > 2)
				close(slave);
			if (master > 2)
				close(master);
		} else {
			dup2(pin[0], 0);
			dup2(pout[1], 1);
			dup2(pout[1], 2);
			close(pin[0]);
			close(pin[1]);
			close(pout[0]);
			close(pout[1]);
		}
		if (cfd > 2)
			close(cfd);
		oldpath = getenv("PATH");
		snprintf(newpath, sizeof(newpath), "/system/bin:/system/xbin:/vendor/bin:/product/bin:%s",
			 oldpath ? oldpath : "/data/local/tmp");
		setenv("PATH", newpath, 1);
		setenv("USER", "root", 1);
		setenv("LOGNAME", "root", 1);
		if (cmd != NULL && cmd[0] != 0)
			execl(shell, base, "-c", cmd, (char *)NULL);
		else
			execl(shell, base, (char *)NULL);
		dprintf(2, "kgslsu: exec %s: %s\n", shell, strerror(errno));
		_exit(127);
	}

	if (use_pty) {
		close(slave);
		to_child = master;
		from_child = master;
	} else {
		close(pin[0]);
		close(pout[1]);
		to_child = pin[1];
		from_child = pout[0];
	}

	while (!child_eof) {
		struct pollfd pfd[2];
		int n = 2;

		pfd[0].fd = cfd;
		pfd[0].events = POLLIN;
		pfd[0].revents = 0;
		pfd[1].fd = from_child;
		pfd[1].events = POLLIN;
		pfd[1].revents = 0;
		{
			int pr = poll(pfd, (nfds_t)n, 1000);

			if (pr < 0) {
				if (errno == EINTR)
					continue;
				break;
			}
			if (pr == 0)
				continue;
			if (pfd[0].revents & (POLLIN | POLLHUP | POLLERR)) {
				uint32_t type, len;
				unsigned char *data = NULL;

				if (recv_frame(cfd, &type, &data, &len) != 0) {
					client_gone = 1;
					break;
				}
				if (type == FR_DATA) {
					if (len > 0)
						(void)write_all(to_child, data, len);
				} else if (type == FR_EOF) {
					if (use_pty)
						(void)kill(-pid, SIGHUP);
					else {
						close(to_child);
						to_child = -1;
						pin[1] = -1;
					}
				} else if (type == FR_WINCH) {
					if (use_pty && len >= 4) {
						uint16_t p[2];
						struct winsize ws;

						memcpy(p, data, 4);
						memset(&ws, 0, sizeof(ws));
						ws.ws_row = p[0];
						ws.ws_col = p[1];
						(void)ioctl(master, TIOCSWINSZ, &ws);
						(void)kill(-pid, SIGWINCH);
					}
				}
				free(data);
			}
			if (pfd[1].revents & (POLLIN | POLLHUP | POLLERR)) {
				unsigned char buf[8192];
				ssize_t r = read(from_child, buf, sizeof(buf));

				if (r > 0) {
					if (send_frame(cfd, FR_DATA, buf, (uint32_t)r) != 0) {
						client_gone = 1;
						break;
					}
				} else if (r < 0 && errno == EINTR) {
					continue;
				} else {
					child_eof = 1;
				}
			}
		}
	}
	if (client_gone) {
		(void)kill(-pid, SIGHUP);
		(void)kill(-pid, SIGKILL);
	}
	while (waitpid(pid, &wst, 0) < 0 && errno == EINTR)
		;
	if (WIFEXITED(wst))
		code = WEXITSTATUS(wst);
	else if (WIFSIGNALED(wst))
		code = 128 + WTERMSIG(wst);
	if (!client_gone)
		(void)send_frame(cfd, FR_EXIT, &code, 4);
	if (to_child >= 0)
		close(to_child);
	if (!use_pty) {
		if (pin[1] >= 0)
			close(pin[1]);
		if (pout[0] >= 0)
			close(pout[0]);
	} else {
		if (master >= 0)
			close(master);
	}
	return 0;
}

static void handle_conn(int cfd)
{
	struct ucred cr;
	socklen_t sl = sizeof(cr);
	struct req_hdr h;
	char *cmd = NULL;
	char *shell = NULL;
	struct g_conf cf;
	int allowed;
	int lockfd = -1;

	if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cr, &sl) != 0) {
		klog("SO_PEERCRED: %s", strerror(errno));
		return;
	}
	if (read_full(cfd, &h, sizeof(h)) != 0)
		return;
	if (h.magic != KSU_MAGIC || h.version != KSU_PROTO) {
		klog("bad request magic=0x%x version=%u", h.magic, h.version);
		return;
	}
	if (h.cmd_len > MAX_CMD || h.shell_len > MAX_SHELL)
		return;
	if (h.cmd_len > 0) {
		cmd = malloc((size_t)h.cmd_len + 1);
		if (cmd == NULL || read_full(cfd, cmd, h.cmd_len) != 0)
			goto out;
		cmd[h.cmd_len] = 0;
	}
	if (h.shell_len > 0) {
		shell = malloc((size_t)h.shell_len + 1);
		if (shell == NULL || read_full(cfd, shell, h.shell_len) != 0)
			goto out;
		shell[h.shell_len] = 0;
	}
	if (shell == NULL)
		shell = strdup("/system/bin/sh");
	if (shell == NULL)
		goto out;

	klog("request uid=%u pid=%d pty=%d shell=%s cmd=%.160s",
	     (unsigned)cr.uid, (int)cr.pid, (int)((h.flags & KSU_FLAG_PTY) != 0),
	     shell, cmd ? cmd : "(interactive)");

	allowed = is_allowed(cr.uid);
	if (!allowed) {
		load_conf(&cf);
		if (cf.manager_uid < 0) {
			(void)send_frame(cfd, FR_ERR, "kgslsu: permission denied (no manager configured)", strlen("kgslsu: permission denied (no manager configured)"));
			goto out;
		}
		lockfd = open(KSU_PROMPT_LOCK, O_RDWR | O_CREAT, 0600);
		if (lockfd < 0 || flock(lockfd, LOCK_EX) != 0) {
			klog("prompt lock: %s", strerror(errno));
			(void)send_frame(cfd, FR_ERR, "kgslsu: prompt lock failed", strlen("kgslsu: prompt lock failed"));
			goto out;
		}
		allowed = prompt_user(cr.uid, cr.pid, shell, cmd ? cmd : "", lockfd);
		flock(lockfd, LOCK_UN);
		close(lockfd);
		if (!allowed) {
			(void)send_frame(cfd, FR_ERR, "kgslsu: permission denied", strlen("kgslsu: permission denied"));
			goto out;
		}
	}
	run_shell(cfd, &h, cmd ? cmd : "", shell);
out:
	free(cmd);
	free(shell);
}

static void setup_env(void)
{
	char newpath[1024];
	const char *old = getenv("PATH");

	snprintf(newpath, sizeof(newpath), "/system/bin:/system/xbin:/vendor/bin:/product/bin:%s",
		 old ? old : "/data/local/tmp");
	setenv("PATH", newpath, 1);
	if (getenv("HOME") == NULL)
		setenv("HOME", "/", 1);
}

static void switch_to_shell_context(void)
{
	int fd = open("/proc/self/attr/current", O_WRONLY);
	const char *ctx = "u:r:shell:s0";

	if (fd < 0) {
		klog("open attr/current: %s", strerror(errno));
		return;
	}
	if (write(fd, ctx, strlen(ctx)) < 0)
		klog("set context %s: %s", ctx, strerror(errno));
	else
		klog("context switched to %s", ctx);
	close(fd);
}

static int server_main(void)
{
	int ls;
	struct sockaddr_un sa;
	struct g_conf cf;

	signal(SIGPIPE, SIG_IGN);
	/* auto-reap handler children; handle_conn's child resets SIGCHLD to DFL before waitpid */
	signal(SIGCHLD, SIG_IGN);
	umask(022);
	setup_env();
	/* u:r:kernel:s0 has no binder access: service list shows 0 services and
	 * am/pm fail with "Can't find service".  u:r:shell:s0 can use binder.
	 * SELinux is permissive here (V10), so switching our own context works. */
	switch_to_shell_context();
	(void)mkdir(KSU_DIR, 0777);
	(void)chmod(KSU_DIR, 0777);
	load_conf(&cf);
	{
		int dl = open(KSU_DIR "/daemon.lock", O_RDWR | O_CREAT, 0600);

		if (dl >= 0 && flock(dl, LOCK_EX | LOCK_NB) != 0) {
			klog("another kgslsu daemon is already running -> exit");
			return 0;
		}
	}

	ls = socket(AF_UNIX, SOCK_STREAM, 0);
	if (ls < 0) {
		klog("socket: %s", strerror(errno));
		return 1;
	}
	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", KSU_SOCK);
	unlink(KSU_SOCK);
	if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
		klog("bind %s: %s", KSU_SOCK, strerror(errno));
		close(ls);
		return 1;
	}
	(void)chmod(KSU_SOCK, 0666);
	if (listen(ls, 32) != 0) {
		klog("listen: %s", strerror(errno));
		close(ls);
		return 1;
	}
	klog("listening on %s (manager_uid=%d timeout=%ds)",
	     KSU_SOCK, cf.manager_uid, cf.timeout_sec);
	for (;;) {
		int c = accept(ls, NULL, NULL);
		pid_t p;

		if (c < 0) {
			if (errno == EINTR)
				continue;
			usleep(100000);
			continue;
		}
		p = fork();
		if (p == 0) {
			close(ls);
			signal(SIGCHLD, SIG_DFL);
			handle_conn(c);
			close(c);
			_exit(0);
		}
		if (p < 0)
			klog("fork: %s", strerror(errno));
		close(c);
	}
}

static void print_allowlist(void)
{
	FILE *f = fopen(KSU_ALLOW, "r");
	char line[256];

	if (f == NULL) {
		printf("(no allowlist: %s)\n", KSU_ALLOW);
		return;
	}
	while (fgets(line, sizeof(line), f) != NULL)
		fputs(line, stdout);
	fclose(f);
}

int main(int argc, char **argv)
{
	if (argc >= 2 && strcmp(argv[1], "--daemon") == 0)
		return server_main();
	if (argc >= 3 && strcmp(argv[1], "--allow") == 0) {
		uid_t u = (uid_t)strtoul(argv[2], NULL, 10);

		if (append_allow(u) != 0)
			return 1;
		printf("allow %u\n", (unsigned)u);
		return 0;
	}
	if (argc >= 2 && strcmp(argv[1], "--list") == 0) {
		print_allowlist();
		return 0;
	}
	if (argc >= 2 && strcmp(argv[1], "--version") == 0) {
		printf("kgslsu %s (daemon)\n", KSU_VERSION);
		return 0;
	}
	return client_main(argc, argv);
}
