/*
 * Automated unit and integration tests for pam_howdy_tpm.c.
 *
 * Uses in-process PAM stubs, a mock systemd-creds executable, and a controlled
 * lstat wrapper (only overriding geteuid()->0 when testing unprivileged happy
 * paths) so every branch can be verified without root or modifying /etc/pam.d.
 */
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <pwd.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

struct pam_handle {
	const char *user;
	char *authtok;
};

static int g_spoof_root_uid = 0;
static char g_mock_creds[PATH_MAX];
static char g_last_log[512];

static int real_lstat(const char *path, struct stat *st)
{
	return lstat(path, st);
}

static int test_lstat(const char *path, struct stat *st)
{
	int rc = real_lstat(path, st);
	if (rc == 0 && g_spoof_root_uid && st->st_uid == geteuid())
		st->st_uid = 0;
	return rc;
}

int pam_get_user(pam_handle_t *pamh, const char **user, const char *prompt)
{
	(void)prompt;
	if (!pamh->user) {
		*user = NULL;
		return PAM_CONV_ERR;
	}
	*user = pamh->user;
	return PAM_SUCCESS;
}

int pam_get_item(const pam_handle_t *pamh, int item_type, const void **item)
{
	if (item_type != PAM_AUTHTOK)
		return PAM_BAD_ITEM;
	*item = pamh->authtok;
	return PAM_SUCCESS;
}

int pam_set_item(pam_handle_t *pamh, int item_type, const void *item)
{
	if (item_type != PAM_AUTHTOK)
		return PAM_BAD_ITEM;
	free(pamh->authtok);
	pamh->authtok = item ? strdup((const char *)item) : NULL;
	return PAM_SUCCESS;
}

void pam_syslog(const pam_handle_t *pamh, int priority, const char *fmt, ...)
{
	va_list ap;
	(void)pamh;
	(void)priority;
	va_start(ap, fmt);
	vsnprintf(g_last_log, sizeof(g_last_log), fmt, ap);
	va_end(ap);
}

const char *pam_strerror(pam_handle_t *pamh, int errnum)
{
	(void)pamh;
	return errnum == PAM_SUCCESS ? "Success" : "PAM error";
}

#define SYSTEMD_CREDS g_mock_creds
#define lstat test_lstat
#include "../src/pam_howdy_tpm.c"
#undef lstat

static void write_file_mode(const char *path, const char *content, mode_t mode)
{
	FILE *f = fopen(path, "w");
	assert(f != NULL);
	if (content)
		fputs(content, f);
	fclose(f);
	assert(chmod(path, mode) == 0);
}

static void setup_mock_creds(const char *path)
{
	const char *script =
		"#!/bin/bash\n"
		"set -eu\n"
		"mode=$1; shift\n"
		"if [[ $mode != decrypt ]]; then exit 2; fi\n"
		"name=\"\"\n"
		"while [[ $# -gt 0 ]]; do\n"
		"  case $1 in\n"
		"    --name) name=$2; shift 2 ;;\n"
		"    --) shift; break ;;\n"
		"    *) break ;;\n"
		"  esac\n"
		"done\n"
		"cred=$1\n"
		"expected_name=$(sed -n '1p' \"$cred\")\n"
		"if [[ \"$name\" != \"$expected_name\" ]]; then exit 1; fi\n"
		"tail -n +2 \"$cred\"\n";
	write_file_mode(path, script, 0700);
}

int main(void)
{
	char tmpdir[] = "/tmp/howdy-tpm-test-XXXXXX";
	char users_dir[PATH_MAX];
	char bad_dir[PATH_MAX];
	char link_path[PATH_MAX];
	char cred_a[PATH_MAX];
	char cred_b[PATH_MAX];
	char cred_root[PATH_MAX];
	char opt_cred_prefix[PATH_MAX + 32];
	char opt_name_prefix[32] = "name_prefix=test-";
	const char *argv[4];

	assert(mkdtemp(tmpdir) != NULL);
	assert(chmod(tmpdir, 0700) == 0);

	snprintf(g_mock_creds, sizeof(g_mock_creds), "%s/mock-systemd-creds", tmpdir);
	setup_mock_creds(g_mock_creds);

	snprintf(users_dir, sizeof(users_dir), "%s/users", tmpdir);
	assert(mkdir(users_dir, 0700) == 0);

	snprintf(opt_cred_prefix, sizeof(opt_cred_prefix), "cred_prefix=%s/", users_dir);

	struct passwd *self_pw = getpwuid(geteuid());
	assert(self_pw != NULL);
	char *self_name = strdup(self_pw->pw_name);
	uid_t self_uid = self_pw->pw_uid;

	struct passwd *nobody_pw = getpwnam("nobody");
	assert(nobody_pw != NULL);
	uid_t nobody_uid = nobody_pw->pw_uid;

	/* 1. Prefix validation & buffer overflow defense */
	{
		struct opts o;
		pam_handle_t h = { self_name, NULL };
		char long_cred_prefix[PATH_MAX];
		char long_name_prefix[MAX_CRED_NAME];
		char cred_path[PATH_MAX];
		char cred_name[MAX_CRED_NAME];

		o.cred_prefix = "relative/path/";
		o.name_prefix = "howdy-tpm-";
		assert(prefixes_valid(&h, &o) == 0);

		o.cred_prefix = "/etc/howdy-tpm/../users/";
		assert(prefixes_valid(&h, &o) == 0);

		o.cred_prefix = "/etc/howdy-tpm/foo..bar/";
		assert(prefixes_valid(&h, &o) == 1);

		o.name_prefix = "";
		assert(prefixes_valid(&h, &o) == 0);

		o.name_prefix = "bad/name";
		assert(prefixes_valid(&h, &o) == 0);

		o.name_prefix = "bad name";
		assert(prefixes_valid(&h, &o) == 0);

		memset(long_cred_prefix, 'a', PATH_MAX - 5);
		long_cred_prefix[0] = '/';
		long_cred_prefix[PATH_MAX - 5] = '\0';
		o.cred_prefix = long_cred_prefix;
		o.name_prefix = "howdy-tpm-";
		assert(format_cred_targets(&h, &o, 1000, cred_path, sizeof(cred_path),
					   cred_name, sizeof(cred_name)) == 0);

		/* Exact boundary: 255 chars fits NAME_MAX + 1, 256 overflows */
		memset(long_name_prefix, 'x', 251);
		long_name_prefix[251] = '\0';
		o.cred_prefix = "/etc/howdy-tpm/users/";
		o.name_prefix = long_name_prefix;
		assert(format_cred_targets(&h, &o, 1000, cred_path, sizeof(cred_path),
					   cred_name, sizeof(cred_name)) == 1);
		assert(strlen(cred_name) == 255);

		memset(long_name_prefix, 'x', 252);
		long_name_prefix[252] = '\0';
		assert(format_cred_targets(&h, &o, 1000, cred_path, sizeof(cred_path),
					   cred_name, sizeof(cred_name)) == 0);
	}

	/* 2. Username validation against system LOGIN_NAME_MAX and passwd */
	{
		struct opts o = { "/etc/howdy-tpm/users/", "howdy-tpm-", 0, 1 };
		uid_t uid = 99999;
		long login_max = sysconf(_SC_LOGIN_NAME_MAX);
		if (login_max <= 0) login_max = LOGIN_NAME_MAX;

		char *too_long = malloc((size_t)login_max + 2);
		assert(too_long != NULL);
		memset(too_long, 'a', (size_t)login_max);
		too_long[login_max] = '\0';

		pam_handle_t h_long = { too_long, NULL };
		assert(resolve_target_uid(&h_long, &o, &uid) == 0);
		free(too_long);

		pam_handle_t h_slash = { "../root", NULL };
		assert(resolve_target_uid(&h_slash, &o, &uid) == 0);

		pam_handle_t h_missing = { "nonexistent_howdy_tpm_user_xyz", NULL };
		assert(resolve_target_uid(&h_missing, &o, &uid) == 0);

		pam_handle_t h_root = { "root", NULL };
		assert(resolve_target_uid(&h_root, &o, &uid) == 0);

		o.allow_root = 1;
		assert(resolve_target_uid(&h_root, &o, &uid) == 1);
		assert(uid == 0);
	}

	/* Prepare credential files for self, nobody, root */
	assert((size_t)snprintf(cred_a, sizeof(cred_a), "%s/%ju.cred",
				users_dir, (uintmax_t)self_uid) < sizeof(cred_a));
	{
		char payload[128];
		snprintf(payload, sizeof(payload), "test-%ju\nsecret-for-self\n", (uintmax_t)self_uid);
		write_file_mode(cred_a, payload, 0600);
	}

	assert((size_t)snprintf(cred_b, sizeof(cred_b), "%s/%ju.cred",
				users_dir, (uintmax_t)nobody_uid) < sizeof(cred_b));
	{
		char payload[128];
		snprintf(payload, sizeof(payload), "test-%ju\nsecret-for-nobody", (uintmax_t)nobody_uid);
		write_file_mode(cred_b, payload, 0600);
	}

	assert((size_t)snprintf(cred_root, sizeof(cred_root), "%s/0.cred",
				users_dir) < sizeof(cred_root));
	write_file_mode(cred_root, "test-0\nsecret-for-root\n", 0600);

	/* 3. Unspoofed real lstat: non-root file owner must be refused */
	if (geteuid() != 0) {
		g_spoof_root_uid = 0;
		pam_handle_t h = { self_name, NULL };
		argv[0] = opt_cred_prefix;
		argv[1] = opt_name_prefix;
		argv[2] = "debug";
		assert(pam_sm_authenticate(&h, 0, 3, argv) == PAM_IGNORE);
		assert(h.authtok == NULL);
	}

	/* 4. Multi-user isolation with spoofed root uid on test files */
	g_spoof_root_uid = 1;
	argv[0] = opt_cred_prefix;
	argv[1] = opt_name_prefix;
	argv[2] = "debug";

	/* 4a. User A gets secret A (one trailing newline stripped) */
	{
		pam_handle_t h = { self_name, NULL };
		assert(pam_sm_authenticate(&h, 0, 3, argv) == PAM_IGNORE);
		assert(h.authtok != NULL);
		assert(strcmp(h.authtok, "secret-for-self") == 0);
		free(h.authtok);
	}

	/* 4b. User B (nobody) gets secret B (no trailing newline) */
	{
		pam_handle_t h = { "nobody", NULL };
		assert(pam_sm_authenticate(&h, 0, 3, argv) == PAM_IGNORE);
		assert(h.authtok != NULL);
		assert(strcmp(h.authtok, "secret-for-nobody") == 0);
		free(h.authtok);
	}

	/* 4c. Root refused by default, allowed with allow_root */
	{
		pam_handle_t h = { "root", NULL };
		assert(pam_sm_authenticate(&h, 0, 3, argv) == PAM_IGNORE);
		assert(h.authtok == NULL);

		const char *argv_root[4] = { opt_cred_prefix, opt_name_prefix, "allow_root", "debug" };
		assert(pam_sm_authenticate(&h, 0, 4, argv_root) == PAM_IGNORE);
		assert(h.authtok != NULL);
		assert(strcmp(h.authtok, "secret-for-root") == 0);
		free(h.authtok);
	}

	/* 4d. Existing PAM_AUTHTOK is never overwritten */
	{
		pam_handle_t h = { self_name, strdup("typed-password") };
		assert(pam_sm_authenticate(&h, 0, 3, argv) == PAM_IGNORE);
		assert(strcmp(h.authtok, "typed-password") == 0);
		free(h.authtok);
	}

	/* 4e. Unenrolled user (remove cred_b) returns PAM_IGNORE with NULL authtok */
	assert(unlink(cred_b) == 0);
	{
		pam_handle_t h = { "nobody", NULL };
		assert(pam_sm_authenticate(&h, 0, 3, argv) == PAM_IGNORE);
		assert(h.authtok == NULL);
	}

	/* 4f. Bad file mode (0644) rejected */
	assert(chmod(cred_a, 0644) == 0);
	{
		pam_handle_t h = { self_name, NULL };
		assert(pam_sm_authenticate(&h, 0, 3, argv) == PAM_IGNORE);
		assert(h.authtok == NULL);
	}
	assert(chmod(cred_a, 0600) == 0);

	/* 4g. Symlink credential rejected */
	assert((size_t)snprintf(link_path, sizeof(link_path), "%s/%ju.cred",
				users_dir, (uintmax_t)nobody_uid) < sizeof(link_path));
	assert(symlink(cred_a, link_path) == 0);
	{
		pam_handle_t h = { "nobody", NULL };
		assert(pam_sm_authenticate(&h, 0, 3, argv) == PAM_IGNORE);
		assert(h.authtok == NULL);
	}
	assert(unlink(link_path) == 0);

	/* 4h. Group/other-writable parent directory rejected */
	snprintf(bad_dir, sizeof(bad_dir), "%s/badusers", tmpdir);
	assert(mkdir(bad_dir, 0777) == 0);
	assert(chmod(bad_dir, 0777) == 0);
	{
		char bad_cred[PATH_MAX];
		char bad_opt[PATH_MAX + 32];
		assert((size_t)snprintf(bad_cred, sizeof(bad_cred), "%s/%ju.cred",
					bad_dir, (uintmax_t)self_uid) < sizeof(bad_cred));
		char payload[128];
		snprintf(payload, sizeof(payload), "test-%ju\nsecret-bad-dir\n", (uintmax_t)self_uid);
		write_file_mode(bad_cred, payload, 0600);
		snprintf(bad_opt, sizeof(bad_opt), "cred_prefix=%s/", bad_dir);
		const char *bad_argv[3] = { bad_opt, opt_name_prefix, "debug" };
		pam_handle_t h = { self_name, NULL };
		assert(pam_sm_authenticate(&h, 0, 3, bad_argv) == PAM_IGNORE);
		assert(h.authtok == NULL);
		assert(unlink(bad_cred) == 0);
	}
	assert(rmdir(bad_dir) == 0);

	/* 4i. Secret exceeding MAX_SECRET (4096) rejected */
	{
		FILE *f = fopen(cred_a, "w");
		assert(f != NULL);
		fprintf(f, "test-%ju\n", (uintmax_t)self_uid);
		for (int i = 0; i < MAX_SECRET + 10; i++)
			fputc('A', f);
		fclose(f);
		assert(chmod(cred_a, 0600) == 0);

		pam_handle_t h = { self_name, NULL };
		assert(pam_sm_authenticate(&h, 0, 3, argv) == PAM_IGNORE);
		assert(h.authtok == NULL);
	}

	/* Cleanup */
	unlink(cred_a);
	unlink(cred_root);
	unlink(g_mock_creds);
	rmdir(users_dir);
	rmdir(tmpdir);
	free(self_name);

	printf("test_pam: ALL PASSED\n");
	return 0;
}
