/* OpenSSH-linked offline verifier. It never opens an authenticator. */
#include "includes.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "ssh-sk.h"
#include "authfile.h"
#include "misc.h"
#include "sshbuf.h"
#include "ssherr.h"
#include "sshkey.h"
#include "sk-api.h"
#include "sshsig.h"

#define PRIVILEGE_MAX_FRAME 65536
#define PRIVILEGE_MAX_FIELD 65536

struct input {
	uint8_t purpose;
	const u_char *key;
	size_t key_len;
	const u_char *record;
	size_t record_len;
	const u_char *signature;
	size_t signature_len;
};

static int
read_all(u_char **out, size_t *out_len)
{
	u_char *buffer = NULL;
	size_t allocated = 4096, used = 0;
	ssize_t count;

	if ((buffer = calloc(1, allocated)) == NULL)
		return -1;
	for (;;) {
		if (used == PRIVILEGE_MAX_FRAME) {
			freezero(buffer, allocated);
			return -1;
		}
		if (used == allocated) {
			size_t next = allocated * 2;
			u_char *grown;
			if (next > PRIVILEGE_MAX_FRAME)
				next = PRIVILEGE_MAX_FRAME;
			if ((grown = reallocarray(buffer, next, 1)) == NULL) {
				freezero(buffer, allocated);
				return -1;
			}
			buffer = grown;
			allocated = next;
		}
		count = read(STDIN_FILENO, buffer + used, allocated - used);
		if (count == -1 && errno == EINTR)
			continue;
		if (count <= 0)
			break;
		used += (size_t)count;
	}
	if (used == 0) {
		freezero(buffer, allocated);
		return -1;
	}
	*out = buffer;
	*out_len = used;
	return 0;
}

static int
read_descriptor(int fd, char **out)
{
	char *buffer = NULL;
	size_t allocated = 32, used = 0;
	ssize_t count;
	if (fd < 3 || (buffer = calloc(1, allocated)) == NULL)
		return -1;
	for (;;) {
		if (used == 1024) {
			freezero(buffer, allocated);
			return -1;
		}
		if (used + 1 == allocated) {
			char *grown;
			allocated *= 2;
			if ((grown = reallocarray(buffer, allocated, 1)) == NULL) {
				freezero(buffer, allocated / 2);
				return -1;
			}
			buffer = grown;
		}
		count = read(fd, buffer + used, allocated - used - 1);
		if (count == -1 && errno == EINTR)
			continue;
		if (count <= 0)
			break;
		used += (size_t)count;
	}
	if (used == 0 || memchr(buffer, '\0', used) != NULL) {
		freezero(buffer, allocated);
		return -1;
	}
	buffer[used] = '\0';
	*out = buffer;
	return 0;
}

static int
consume_admission(int fd)
{
	u_char token[2];
	ssize_t count;
	if (fd < 3)
		return -1;
	for (;;) {
		count = read(fd, token, sizeof(token));
		if (count == -1 && errno == EINTR)
			continue;
		break;
	}
	return count == 1 && token[0] == 'A' ? 0 : -1;
}

static int
parse_fd(const char *text, int *out)
{
	const char *error = NULL;
	long long value = strtonum(text, 3, INT_MAX, &error);
	if (error != NULL)
		return -1;
	*out = (int)value;
	return 0;
}

static int
read_frame(u_char **out, size_t *out_len)
{
	uint32_t length;
	const u_char *at;
	if (read_all(out, out_len) != 0 || *out_len < 4)
		return -1;
	at = *out;
	length = ((uint32_t)at[0] << 24) | ((uint32_t)at[1] << 16) |
	    ((uint32_t)at[2] << 8) | (uint32_t)at[3];
	if (length > PRIVILEGE_MAX_FRAME || length != *out_len - 4)
		return -1;
	return 0;
}

static int
take_u32(const u_char **at, size_t *remaining, uint32_t *out)
{
	if (*remaining < 4)
		return -1;
	*out = ((uint32_t)(*at)[0] << 24) | ((uint32_t)(*at)[1] << 16) |
	    ((uint32_t)(*at)[2] << 8) | (uint32_t)(*at)[3];
	*at += 4;
	*remaining -= 4;
	return 0;
}

static int
take_field(const u_char **at, size_t *remaining, const u_char **out,
    size_t *out_len)
{
	uint32_t size;
	if (take_u32(at, remaining, &size) != 0 || size > PRIVILEGE_MAX_FIELD ||
	    size > *remaining)
		return -1;
	*out = *at;
	*out_len = size;
	*at += size;
	*remaining -= size;
	return 0;
}

static int
parse_input(const u_char *raw, size_t raw_len, struct input *out)
{
	const u_char *at = raw;
	size_t remaining = raw_len;
	if (remaining < 6 || memcmp(at, "PVRQ", 4) != 0 || at[4] != 1)
		return -1;
	out->purpose = at[5];
	at += 6;
	remaining -= 6;
	if (take_field(&at, &remaining, &out->key, &out->key_len) != 0 ||
	    take_field(&at, &remaining, &out->record, &out->record_len) != 0 ||
	    take_field(&at, &remaining, &out->signature, &out->signature_len) != 0 ||
	    remaining != 0 || out->key_len == 0 || out->record_len == 0 ||
	    out->signature_len == 0)
		return -1;
	return 0;
}

static const char *
namespace_for(uint8_t purpose)
{
	switch (purpose) {
	case 1:
		return "omarchy-privilege-challenge-v1";
	case 2:
		return "omarchy-privilege-origin-v1";
	case 3:
		return "omarchy-privilege-route-v1";
	case 4:
		return "omarchy-privilege-approval-v1";
	default:
		return NULL;
	}
}

static const char *
purpose_name(uint8_t purpose)
{
	switch (purpose) {
	case 1:
		return "challenge";
	case 2:
		return "origin";
	case 3:
		return "route";
	case 4:
		return "approval";
	default:
		return NULL;
	}
}

static int
write_all(const u_char *data, size_t len)
{
	ssize_t written;
	while (len > 0) {
		written = write(STDOUT_FILENO, data, len);
		if (written == -1 && errno == EINTR)
			continue;
		if (written <= 0)
			return -1;
		data += written;
		len -= (size_t)written;
	}
	return 0;
}

static int
put_length(u_char output[4], size_t value)
{
	if (value > UINT32_MAX)
		return -1;
	output[0] = (u_char)(value >> 24);
	output[1] = (u_char)(value >> 16);
	output[2] = (u_char)(value >> 8);
	output[3] = (u_char)value;
	return 0;
}

static int
write_verified(const struct input *input)
{
	u_char length[4];
	if (put_length(length, input->key_len) != 0 || write_all((const u_char *)"PVFY", 4) != 0 ||
	    write_all((const u_char *)"\001", 1) != 0 || write_all(&input->purpose, 1) != 0 ||
	    write_all(length, sizeof(length)) != 0 || write_all(input->key, input->key_len) != 0 ||
	    put_length(length, input->record_len) != 0 || write_all(length, sizeof(length)) != 0 ||
	    write_all(input->record, input->record_len) != 0)
		return -1;
	return 0;
}

static int
verify(const char *role, const char *requested_purpose)
{
	u_char *raw = NULL;
	size_t raw_len = 0;
	struct input input;
	struct sshbuf *signature = NULL, *record = NULL;
	struct sshkey *expected = NULL, *actual = NULL;
	struct sshkey_sig_details *details = NULL;
	const char *signature_namespace;
	int result = -1;

	if (read_all(&raw, &raw_len) != 0 || parse_input(raw, raw_len, &input) != 0 ||
	    (signature_namespace = namespace_for(input.purpose)) == NULL ||
	    purpose_name(input.purpose) == NULL ||
	    strcmp(purpose_name(input.purpose), requested_purpose) != 0 ||
	    (signature = sshbuf_from(input.signature, input.signature_len)) == NULL ||
	    (record = sshbuf_from(input.record, input.record_len)) == NULL ||
	    sshkey_from_blob(input.key, input.key_len, &expected) != 0 ||
	    sshsig_verifyb(signature, record, signature_namespace, &actual, &details) != 0 ||
	    !sshkey_equal_public(expected, actual))
		goto done;
	if (strcmp(role, "approval") == 0) {
		if (input.purpose != 4 || !sshkey_is_sk(expected) ||
		    expected->sk_application == NULL ||
		    strcmp(expected->sk_application, "ssh:omarchy-privilege-approval-v1") != 0 ||
		    details == NULL ||
		    (details->sk_flags & (SSH_SK_USER_PRESENCE_REQD | SSH_SK_USER_VERIFICATION_REQD)) !=
		    (SSH_SK_USER_PRESENCE_REQD | SSH_SK_USER_VERIFICATION_REQD))
			goto done;
	} else if (strcmp(role, "broker") == 0) {
		if (input.purpose == 4 || sshkey_is_sk(expected))
			goto done;
	} else
		goto done;
	result = write_verified(&input);
done:
	sshkey_sig_details_free(details);
	sshkey_free(actual);
	sshkey_free(expected);
	sshbuf_free(record);
	sshbuf_free(signature);
	if (raw != NULL)
		freezero(raw, raw_len);
	return result;
}

static int
sign_frame(const char *role, const char *requested_purpose, const char *handle,
    const char *provider, int admission_fd, int pin_fd)
{
	u_char *frame = NULL;
	size_t frame_len = 0;
	char *pin = NULL;
	const char *signature_namespace;
	struct sshbuf *message = NULL, *signature = NULL;
	struct sshkey *key = NULL;
	int result = -1;

	if ((signature_namespace = namespace_for((uint8_t)(strcmp(requested_purpose, "challenge") == 0 ? 1 :
	    strcmp(requested_purpose, "origin") == 0 ? 2 : strcmp(requested_purpose, "route") == 0 ? 3 :
	    strcmp(requested_purpose, "approval") == 0 ? 4 : 0))) == NULL || read_frame(&frame, &frame_len) != 0)
		goto done;
	if (strcmp(role, "approval") == 0) {
		if (strcmp(requested_purpose, "approval") != 0 || provider == NULL ||
		    consume_admission(admission_fd) != 0 || read_descriptor(pin_fd, &pin) != 0)
			goto done;
	} else if (strcmp(role, "broker") != 0 || strcmp(requested_purpose, "approval") == 0 ||
	    provider != NULL || admission_fd != -1 || pin_fd != -1)
		goto done;
	if (sshkey_load_private(handle, pin, &key, NULL) != 0)
		goto done;
	if (strcmp(role, "approval") == 0) {
		if (!sshkey_is_sk(key) || key->sk_application == NULL ||
		    strcmp(key->sk_application, "ssh:omarchy-privilege-approval-v1") != 0)
			goto done;
		key->sk_flags = SSH_SK_USER_PRESENCE_REQD | SSH_SK_USER_VERIFICATION_REQD;
	} else if (sshkey_is_sk(key))
		goto done;
	if ((message = sshbuf_from(frame, frame_len)) == NULL ||
	    sshsig_signb(key, NULL, provider, pin, message, signature_namespace, &signature, NULL, NULL) != 0)
		goto done;
	result = write_all(sshbuf_ptr(signature), sshbuf_len(signature));
done:
	sshbuf_free(signature);
	sshbuf_free(message);
	sshkey_free(key);
	if (pin != NULL)
		freezero(pin, strlen(pin));
	if (frame != NULL)
		freezero(frame, frame_len);
	return result;
}

int
main(int argc, char **argv)
{
	if (argc == 2 && strcmp(argv[1], "--capabilities") == 0) {
#ifdef PRIVILEGE_PROOF_PROVIDER
		return printf("{\"version\":1,\"proof_provider\":true,\"offline_verify\":true}\n") < 0;
#else
		return printf("{\"version\":1,\"proof_provider\":false,\"offline_verify\":true}\n") < 0;
#endif
	}
	if (argc == 5 && strcmp(argv[1], "--role") == 0 && strcmp(argv[3], "--purpose") == 0)
		return verify(argv[2], argv[4]) == 0 ? 0 : 1;
	if (argc == 5 && strcmp(argv[1], "--purpose") == 0 && strcmp(argv[3], "--key") == 0)
		return sign_frame("broker", argv[2], argv[4], NULL, -1, -1) == 0 ? 0 : 1;
	if (argc == 11 && strcmp(argv[1], "--purpose") == 0 && strcmp(argv[3], "--handle") == 0 &&
	    strcmp(argv[5], "--provider") == 0 && strcmp(argv[7], "--admission-fd") == 0 &&
	    strcmp(argv[9], "--pin-fd") == 0) {
		int admission_fd, pin_fd;
		if (parse_fd(argv[8], &admission_fd) != 0 || parse_fd(argv[10], &pin_fd) != 0)
			return 64;
		return sign_frame("approval", argv[2], argv[4], argv[6], admission_fd, pin_fd) == 0 ? 0 : 1;
	}
	return 64;
}
