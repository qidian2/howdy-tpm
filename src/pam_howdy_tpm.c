/*
 * pam_howdy_tpm — release a TPM-sealed secret as PAM_AUTHTOK.
 *
 * THE PROBLEM
 *   Biometric auth (Howdy) proves who you are but produces no password. Any
 *   later module that needs one -- pam_kwallet5, pam_gnome_keyring -- finds
 *   PAM_AUTHTOK empty and prompts. The user has just been identified by face
 *   and is then asked for a password anyway, which defeats the point.
 *
 *   A face cannot supply the password itself. Face encodings are fuzzy: two
 *   captures of the same face differ (measured 0.08-0.38 Euclidean distance on
 *   the author's own enrolment), which is why matching uses a distance
 *   threshold rather than equality. There is nothing stable to derive a key
 *   from.
 *
 * THE APPROACH
 *   Keep the secret in the TPM. The face match does not become the key, it
 *   authorises the release of one. This is how Windows Hello unlocks BitLocker,
 *   and it is the only arrangement where "unlock with your face" is not just
 *   storing the password in a file.
 *
 * WHERE IT GOES IN THE STACK
 *   At the point the preceding auth modules CONVERGE on success -- i.e. the
 *   target of pam_howdy's `success=N` jump, before the modules that consume
 *   PAM_AUTHTOK:
 *
 *     auth [success=N default=ignore] pam_howdy.so
 *     auth [success=1 default=bad]    pam_unix.so try_first_pass nullok
 *     ...
 *     auth optional                   pam_howdy_tpm.so    <-- here
 *     auth optional                   pam_kwallet5.so
 *
 *   Placing it immediately AFTER pam_howdy would be wrong: on success howdy
 *   jumps over it, so it would run only when face auth FAILED -- exactly
 *   backwards.
 *
 * WHY IT IS SAFE ON THE PASSWORD PATH
 *   It only acts when PAM_AUTHTOK is unset or empty. If the user typed a
 *   password, pam_unix has already stored it and this module does nothing. So
 *   one placement serves both paths without needing to know which one ran.
 *
 * WHAT IT DOES NOT DO
 *   It never authenticates anybody. It returns PAM_IGNORE in every path, so it
 *   cannot grant access, and a failure here degrades to "you get a password
 *   prompt", never to "anyone gets in".
 *
 * MULTI-USER IDENTITY
 *   Credentials are isolated per numeric UID rather than username:
 *     path: <cred_prefix><uid>.cred   (default /etc/howdy-tpm/users/<uid>.cred)
 *     name: <name_prefix><uid>        (default howdy-tpm-<uid>)
 *   Root (uid 0) is refused unless `allow_root` is explicitly set.
 *
 * Options:
 *   cred_prefix=PREFIX  sealed credential prefix (default /etc/howdy-tpm/users/)
 *   name_prefix=PREFIX  credential name prefix   (default howdy-tpm-)
 *   allow_root          allow uid 0 (disabled by default)
 *   debug               log decisions (never the secret)
 *
 * SPDX-License-Identifier: MIT
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <syslog.h>        /* LOG_* priorities for pam_syslog */
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif
#ifndef NAME_MAX
#define NAME_MAX 255
#endif
#ifndef LOGIN_NAME_MAX
#define LOGIN_NAME_MAX 256
#endif

#define DEFAULT_CRED_PREFIX "/etc/howdy-tpm/users/"
#define DEFAULT_NAME_PREFIX "howdy-tpm-"
#ifndef SYSTEMD_CREDS
#define SYSTEMD_CREDS "/usr/bin/systemd-creds"
#endif
#define MAX_SECRET 4096
#define MAX_CRED_NAME (NAME_MAX + 1)
#define MAX_PWBUF_SIZE (1024 * 1024)

struct opts {
	const char *cred_prefix;
	const char *name_prefix;
	int allow_root;
	int debug;
};

static void parse_opts(struct opts *o, int argc, const char **argv)
{
	o->cred_prefix = DEFAULT_CRED_PREFIX;
	o->name_prefix = DEFAULT_NAME_PREFIX;
	o->allow_root = 0;
	o->debug = 0;

	for (int i = 0; i < argc; i++) {
		if (!strncmp(argv[i], "cred_prefix=", 12))
			o->cred_prefix = argv[i] + 12;
		else if (!strncmp(argv[i], "name_prefix=", 12))
			o->name_prefix = argv[i] + 12;
		else if (!strcmp(argv[i], "allow_root"))
			o->allow_root = 1;
		else if (!strcmp(argv[i], "debug"))
			o->debug = 1;
	}
}

static int has_dotdot_segment(const char *path)
{
	const char *p = path;

	while (*p) {
		while (*p == '/')
			p++;
		if (!*p)
			break;
		const char *end = strchr(p, '/');
		size_t seg_len = end ? (size_t)(end - p) : strlen(p);
		if (seg_len == 2 && p[0] == '.' && p[1] == '.')
			return 1;
		if (!end)
			break;
		p = end + 1;
	}
	return 0;
}

static int prefixes_valid(pam_handle_t *pamh, const struct opts *o)
{
	if (!o->cred_prefix || !*o->cred_prefix || o->cred_prefix[0] != '/') {
		pam_syslog(pamh, LOG_ERR,
			   "invalid cred_prefix (must be non-empty absolute path)");
		return 0;
	}
	if (has_dotdot_segment(o->cred_prefix)) {
		pam_syslog(pamh, LOG_ERR,
			   "invalid cred_prefix (must not contain '..' segment)");
		return 0;
	}
	if (!o->name_prefix || !*o->name_prefix) {
		pam_syslog(pamh, LOG_ERR,
			   "invalid name_prefix (must be non-empty)");
		return 0;
	}
	for (const char *p = o->name_prefix; *p; p++) {
		unsigned char c = (unsigned char)*p;
		if (c <= 0x20 || c == 0x7f || c == '/') {
			pam_syslog(pamh, LOG_ERR,
				   "invalid character in name_prefix");
			return 0;
		}
	}
	return 1;
}

/*
 * Resolve PAM_USER to a numeric uid_t after enforcing system login name limits.
 *
 * Returns 1 on success with *uid_out set, 0 if the user should be ignored
 * (invalid, missing, or root without allow_root).
 */
static int resolve_target_uid(pam_handle_t *pamh, const struct opts *o, uid_t *uid_out)
{
	const char *user = NULL;
	long login_max;
	size_t ulen;
	long init_sz;
	size_t bufsz;
	char *pwbuf = NULL;
	struct passwd pwd;
	struct passwd *result = NULL;
	int rc;

	rc = pam_get_user(pamh, &user, NULL);
	if (rc != PAM_SUCCESS || !user || !*user) {
		if (o->debug)
			pam_syslog(pamh, LOG_DEBUG, "PAM_USER unavailable, ignoring");
		return 0;
	}

	login_max = sysconf(_SC_LOGIN_NAME_MAX);
	if (login_max <= 0)
		login_max = LOGIN_NAME_MAX;

	ulen = strnlen(user, (size_t)login_max);
	if (ulen == 0 || ulen >= (size_t)login_max) {
		pam_syslog(pamh, LOG_WARNING,
			   "PAM_USER exceeds system login name limit (%ld)",
			   login_max - 1);
		return 0;
	}

	for (size_t i = 0; i < ulen; i++) {
		unsigned char c = (unsigned char)user[i];
		if (c < 0x20 || c == 0x7f || c == '/') {
			pam_syslog(pamh, LOG_WARNING,
				   "PAM_USER contains invalid character, refusing");
			return 0;
		}
	}

	init_sz = sysconf(_SC_GETPW_R_SIZE_MAX);
	bufsz = (init_sz > 0) ? (size_t)init_sz : 16384;
	if (bufsz > MAX_PWBUF_SIZE)
		bufsz = MAX_PWBUF_SIZE;

	for (;;) {
		char *tmp = realloc(pwbuf, bufsz);
		if (!tmp) {
			free(pwbuf);
			pam_syslog(pamh, LOG_ERR, "out of memory resolving user");
			return 0;
		}
		pwbuf = tmp;
		result = NULL;
		rc = getpwnam_r(user, &pwd, pwbuf, bufsz, &result);
		if (rc == ERANGE && bufsz < MAX_PWBUF_SIZE) {
			size_t next = bufsz * 2;
			bufsz = (next > MAX_PWBUF_SIZE || next < bufsz)
				? MAX_PWBUF_SIZE : next;
			continue;
		}
		break;
	}

	if (rc != 0 || !result) {
		if (o->debug)
			pam_syslog(pamh, LOG_DEBUG,
				   "user lookup failed for PAM_USER (%d)", rc);
		free(pwbuf);
		return 0;
	}

	*uid_out = pwd.pw_uid;
	free(pwbuf);

	if (*uid_out == 0 && !o->allow_root) {
		if (o->debug)
			pam_syslog(pamh, LOG_DEBUG,
				   "refusing uid 0 without allow_root");
		return 0;
	}

	return 1;
}

static int format_cred_targets(pam_handle_t *pamh, const struct opts *o, uid_t uid,
			       char *cred_path, size_t cred_path_sz,
			       char *cred_name, size_t cred_name_sz)
{
	int n;

	n = snprintf(cred_path, cred_path_sz, "%s%ju.cred",
		     o->cred_prefix, (uintmax_t)uid);
	if (n < 0 || (size_t)n >= cred_path_sz) {
		pam_syslog(pamh, LOG_ERR,
			   "credential path exceeds PATH_MAX (%zu)", cred_path_sz);
		return 0;
	}

	n = snprintf(cred_name, cred_name_sz, "%s%ju",
		     o->name_prefix, (uintmax_t)uid);
	if (n < 0 || (size_t)n >= cred_name_sz) {
		pam_syslog(pamh, LOG_ERR,
			   "credential name exceeds limit (%zu)", cred_name_sz);
		return 0;
	}

	return 1;
}

/*
 * Refuse to read a credential unless its parent directory and the file itself
 * are root-owned, non-symlinks, and properly restricted.
 *
 * Not paranoia: this file's contents become the authentication token for
 * whatever consumes it downstream. If a non-root user can write it or swap it
 * via symlink, that user chooses your wallet password. Checking here rather
 * than trusting the installer means a later chmod cannot silently widen the
 * hole.
 */
static int cred_file_sane(pam_handle_t *pamh, const struct opts *o,
			  const char *cred_path)
{
	char parent_dir[PATH_MAX];
	char *slash;
	struct stat pst;
	struct stat st;
	int n;

	if (lstat(cred_path, &st) != 0) {
		if (o->debug)
			pam_syslog(pamh, LOG_DEBUG, "no credential at %s (%m)",
				   cred_path);
		return 0;
	}

	n = snprintf(parent_dir, sizeof(parent_dir), "%s", cred_path);
	if (n < 0 || (size_t)n >= sizeof(parent_dir)) {
		pam_syslog(pamh, LOG_ERR, "parent path overflow for %s", cred_path);
		return 0;
	}

	slash = strrchr(parent_dir, '/');
	if (!slash) {
		pam_syslog(pamh, LOG_ERR, "%s has no parent directory", cred_path);
		return 0;
	}
	while (slash > parent_dir && slash[-1] == '/')
		slash--;
	if (slash == parent_dir)
		parent_dir[1] = '\0';
	else
		*slash = '\0';

	if (lstat(parent_dir, &pst) != 0) {
		pam_syslog(pamh, LOG_WARNING,
			   "cannot lstat parent directory %s (%m)", parent_dir);
		return 0;
	}
	if (!S_ISDIR(pst.st_mode)) {
		pam_syslog(pamh, LOG_WARNING,
			   "%s is not a real directory (symlink refused)",
			   parent_dir);
		return 0;
	}
	if (pst.st_uid != 0) {
		pam_syslog(pamh, LOG_WARNING,
			   "%s is owned by uid %u, refusing (must be root)",
			   parent_dir, (unsigned)pst.st_uid);
		return 0;
	}
	if (pst.st_mode & (S_IWGRP | S_IWOTH)) {
		pam_syslog(pamh, LOG_WARNING,
			   "%s is mode %04o, refusing (group/other writable)",
			   parent_dir, pst.st_mode & 07777);
		return 0;
	}

	if (!S_ISREG(st.st_mode)) {
		pam_syslog(pamh, LOG_WARNING,
			   "%s is not a regular file (symlink refused)",
			   cred_path);
		return 0;
	}
	if (st.st_uid != 0) {
		pam_syslog(pamh, LOG_WARNING,
			   "%s is owned by uid %u, refusing (must be root)",
			   cred_path, (unsigned)st.st_uid);
		return 0;
	}
	if (st.st_mode & (S_IRWXG | S_IRWXO)) {
		pam_syslog(pamh, LOG_WARNING,
			   "%s is mode %04o, refusing (must be 0600)",
			   cred_path, st.st_mode & 07777);
		return 0;
	}
	return 1;
}

/*
 * Unseal via systemd-creds. Fork/exec rather than linking libsystemd: the
 * surface is one well-defined binary, the secret crosses a pipe we control,
 * and there is no in-process crypto state to leak.
 */
static char *unseal(pam_handle_t *pamh, const char *cred_name,
		    const char *cred_path)
{
	int fds[2];
	pid_t pid;
	char *buf = NULL;
	size_t len = 0;
	int overflow = 0;
	int status = 0;

	if (pipe(fds) != 0) {
		pam_syslog(pamh, LOG_ERR, "pipe: %m");
		return NULL;
	}

	pid = fork();
	if (pid < 0) {
		pam_syslog(pamh, LOG_ERR, "fork: %m");
		close(fds[0]); close(fds[1]);
		return NULL;
	}

	if (pid == 0) {
		int devnull = open("/dev/null", O_RDWR);
		close(fds[0]);
		if (dup2(fds[1], STDOUT_FILENO) < 0) _exit(127);
		if (devnull >= 0) {
			dup2(devnull, STDIN_FILENO);
			/* stderr to /dev/null: systemd-creds is chatty on
			 * failure and PAM stderr can reach the login screen. */
			dup2(devnull, STDERR_FILENO);
			if (devnull > STDERR_FILENO) close(devnull);
		}
		close(fds[1]);
		execl(SYSTEMD_CREDS, "systemd-creds", "decrypt",
		      "--name", cred_name, "--", cred_path, "-", (char *)NULL);
		_exit(127);
	}

	close(fds[1]);

	buf = calloc(1, MAX_SECRET + 1);
	if (buf) {
		ssize_t n;
		while (len < MAX_SECRET &&
		       (n = read(fds[0], buf + len, MAX_SECRET - len)) > 0)
			len += (size_t)n;
		if (len == MAX_SECRET) {
			char extra;
			if (read(fds[0], &extra, 1) > 0)
				overflow = 1;
		}
	}
	close(fds[0]);

	if (waitpid(pid, &status, 0) < 0 ||
	    !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		pam_syslog(pamh, LOG_NOTICE,
			   "systemd-creds could not unseal %s (TPM state changed?)",
			   cred_path);
		if (buf) { explicit_bzero(buf, MAX_SECRET + 1); free(buf); }
		return NULL;
	}

	if (overflow) {
		pam_syslog(pamh, LOG_ERR,
			   "unsealed secret in %s exceeds %d bytes, refusing",
			   cred_path, MAX_SECRET);
		if (buf) { explicit_bzero(buf, MAX_SECRET + 1); free(buf); }
		return NULL;
	}

	if (!buf || len == 0) {
		if (buf) { explicit_bzero(buf, MAX_SECRET + 1); free(buf); }
		return NULL;
	}

	/*
	 * Strip ONE trailing newline. systemd-creds is byte-exact, so a
	 * credential sealed from `echo` carries a \n that would be handed to
	 * pam_kwallet5 as part of the password and fail to unlock -- silently,
	 * and looking exactly like a wrong password.
	 */
	if (buf[len - 1] == '\n')
		buf[--len] = '\0';

	return buf;
}

int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	struct opts o;
	const void *existing = NULL;
	uid_t uid = 0;
	char cred_path[PATH_MAX];
	char cred_name[MAX_CRED_NAME];
	char *secret;
	int rc;

	(void)flags;
	parse_opts(&o, argc, argv);

	/*
	 * If something already established a token -- normally pam_unix on the
	 * password path -- leave it alone. Overwriting it would replace the
	 * password the user actually typed.
	 */
	if (pam_get_item(pamh, PAM_AUTHTOK, &existing) == PAM_SUCCESS &&
	    existing && *(const char *)existing) {
		if (o.debug)
			pam_syslog(pamh, LOG_DEBUG,
				   "PAM_AUTHTOK already set, doing nothing");
		return PAM_IGNORE;
	}

	if (!prefixes_valid(pamh, &o))
		return PAM_IGNORE;

	if (!resolve_target_uid(pamh, &o, &uid))
		return PAM_IGNORE;

	if (!format_cred_targets(pamh, &o, uid, cred_path, sizeof(cred_path),
				 cred_name, sizeof(cred_name)))
		return PAM_IGNORE;

	if (!cred_file_sane(pamh, &o, cred_path))
		return PAM_IGNORE;

	secret = unseal(pamh, cred_name, cred_path);
	if (!secret)
		return PAM_IGNORE;

	rc = pam_set_item(pamh, PAM_AUTHTOK, secret);

	/* pam_set_item copies; wipe ours rather than leaving it in the heap. */
	explicit_bzero(secret, MAX_SECRET + 1);
	free(secret);

	if (rc != PAM_SUCCESS) {
		pam_syslog(pamh, LOG_ERR, "pam_set_item(PAM_AUTHTOK): %s",
			   pam_strerror(pamh, rc));
		return PAM_IGNORE;
	}

	if (o.debug)
		pam_syslog(pamh, LOG_DEBUG,
			   "released TPM-sealed secret for uid %ju as PAM_AUTHTOK",
			   (uintmax_t)uid);

	/*
	 * PAM_IGNORE, always. This module supplies a token; it does not decide
	 * whether anyone may log in. Returning PAM_SUCCESS here would let a
	 * readable credential file substitute for authentication.
	 */
	return PAM_IGNORE;
}

int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh; (void)flags; (void)argc; (void)argv;
	return PAM_IGNORE;
}
