/* Role-locked OpenSSH helpers. The verifier has no provider or signing path. */
#include "includes.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "authfile.h"
#include "misc.h"
#include "ssh-sk.h"
#include "ssherr.h"
#include "sk-api.h"
#include "sshbuf.h"
#include "sshkey.h"
#include "sshsig.h"

#if defined(PRIVILEGE_BINARY_SIGN) + defined(PRIVILEGE_BINARY_VERIFY) + defined(PRIVILEGE_BINARY_BROKER) != 1
#error "compile exactly one role-locked privilege helper"
#endif

#define MAX_PAYLOAD 65536U
#define MAX_WIRE (MAX_PAYLOAD + 4U)
#define MAX_VERIFY_REQUEST (3U * MAX_PAYLOAD + 18U)
#define MAX_ARGS 64U
#define MAX_ALLOWED_KEYS 8U
#define MAX_ARG_BYTES 4096U
#define MAX_ARG_TOTAL 16384U
#define MAX_RENDERED 16384U
#define DISPLAY_LIMIT 256U
#define APPROVAL_SK_APPLICATION "ssh:ntw"

struct input { uint8_t purpose; const u_char *key, *record, *signature; size_t key_len, record_len, signature_len; };

static int
read_all(u_char **out, size_t *out_len, size_t maximum)
{
	u_char *buffer = NULL;
	size_t allocated = 4096, used = 0;
	ssize_t count;
	if ((buffer = calloc(1, allocated)) == NULL)
		return -1;
	for (;;) {
		if (used == maximum) {
			u_char extra;
			count = read(STDIN_FILENO, &extra, 1);
			if (count == 0)
				break;
			freezero(buffer, allocated);
			return -1;
		}
		if (used == allocated) {
			size_t next = allocated * 2;
			u_char *grown;
			if (next > maximum) next = maximum;
			if ((grown = reallocarray(buffer, next, 1)) == NULL) { freezero(buffer, allocated); return -1; }
			buffer = grown; allocated = next;
		}
		count = read(STDIN_FILENO, buffer + used, allocated - used);
		if (count == -1 && errno == EINTR) continue;
		if (count <= 0) break;
		used += (size_t)count;
	}
	if (used == 0) { freezero(buffer, allocated); return -1; }
	*out = buffer; *out_len = used;
	return 0;
}

static int take_u32(const u_char **at, size_t *left, uint32_t *out) {
	if (*left < 4) return -1;
	*out = ((uint32_t)(*at)[0] << 24) | ((uint32_t)(*at)[1] << 16) | ((uint32_t)(*at)[2] << 8) | (*at)[3];
	*at += 4; *left -= 4; return 0;
}
static int take_u16(const u_char **at, size_t *left, uint16_t *out) {
	if (*left < 2) return -1;
	*out = ((uint16_t)(*at)[0] << 8) | (*at)[1];
	*at += 2; *left -= 2; return 0;
}
static int take_u64(const u_char **at, size_t *left, uint64_t *out) {
	uint32_t high, low;
	if (take_u32(at, left, &high) || take_u32(at, left, &low)) return -1;
	*out = ((uint64_t)high << 32) | low; return 0;
}
static int take_bytes(const u_char **at, size_t *left, size_t size, const u_char **out) {
	if (size > *left) return -1;
	*out = *at; *at += size; *left -= size; return 0;
}
static int take_field(const u_char **at, size_t *left, const u_char **out, size_t *size) {
	uint32_t raw;
	if (take_u32(at, left, &raw) || raw > MAX_PAYLOAD || take_bytes(at, left, raw, out)) return -1;
	*size = raw; return 0;
}
static int bytes_nonzero(const u_char *value, size_t size) {
	size_t index;
	for (index = 0; index < size; ++index) if (value[index] != 0) return 1;
	return 0;
}
/* The broker's origin_record is a separate, unframed POR v1 grammar. */
#if defined(PRIVILEGE_BINARY_VERIFY) || defined(PRIVILEGE_BINARY_BROKER)
static int parse_origin(const u_char *record, size_t record_len) {
	const u_char *at = record, *field;
	size_t left = record_len, field_len;
	if (left < 4 || left > MAX_PAYLOAD || memcmp(at, "POR\001", 4) != 0) return -1;
	at += 4; left -= 4;
	if (take_bytes(&at, &left, 16, &field) ||
	    take_bytes(&at, &left, 16, &field) ||
	    take_bytes(&at, &left, 32, &field) ||
	    take_bytes(&at, &left, 24, &field) ||
	    take_field(&at, &left, &field, &field_len) || field_len == 0 ||
	    take_field(&at, &left, &field, &field_len) || field_len == 0 || left != 0) return -1;
	return 0;
}

/* PST v1 is a separate, unframed broker status grammar, bounded to 2048 bytes. */
static int status_field(const u_char **at, size_t *left, const u_char **out,
    size_t *size, size_t maximum) {
	return take_field(at, left, out, size) || *size == 0 || *size > maximum ? -1 : 0;
}
static int parse_status(const u_char *record, size_t record_len) {
	const u_char *at = record, *field;
	size_t left = record_len, field_len;
	uint32_t uid, code;
	uint64_t ignored, deadline;
	u_char tag, outcome;
	if (left < 5 || left > 2048 || memcmp(at, "PST\001", 4) != 0) return -1;
	at += 4; left -= 4;
	tag = *at++; --left;
	if (tag < 1 || tag > 3 ||
	    take_bytes(&at, &left, 16, &field) || !bytes_nonzero(field, 16) ||
	    take_bytes(&at, &left, 16, &field) || !bytes_nonzero(field, 16) ||
	    take_bytes(&at, &left, 32, &field) || !bytes_nonzero(field, 32)) return -1;
	if (tag == 1) {
		if (status_field(&at, &left, &field, &field_len, 32) || field_len != 32 ||
		    take_u64(&at, &left, &ignored) ||
		    status_field(&at, &left, &field, &field_len, 512) ||
		    status_field(&at, &left, &field, &field_len, 512) ||
		    take_u32(&at, &left, &uid) || uid == 0 ||
		    take_u64(&at, &left, &deadline) || deadline == 0 ||
		    deadline > UINT64_C(600000000000)) return -1;
	} else {
		if (take_bytes(&at, &left, 32, &field)) return -1;
		if (tag == 2) {
			if (status_field(&at, &left, &field, &field_len, 512) ||
			    take_u32(&at, &left, &uid) || uid == 0) return -1;
		} else {
			if (left == 0) return -1;
			outcome = *at++; --left;
			if (outcome > 4) return -1;
			if (outcome >= 3 &&
			    (take_u32(&at, &left, &code) ||
			    (outcome == 3 && code > 255) ||
			    (outcome == 4 && (code == 0 || code > 64)))) return -1;
		}
	}
	return left == 0 ? 0 : -1;
}

/* PTXR v1 wraps one PST outcome under a separate broker signature purpose. */
static int parse_target_exchange_result(const u_char *record, size_t record_len) {
	const u_char *at = record, *outcome;
	size_t left = record_len, outcome_len;
	u_char operation;
	if (left < 12 || left > 4096 || memcmp(at, "PTXR\001\270", 6) != 0) return -1;
	at += 6; left -= 6;
	operation = *at++; --left;
	if (operation < 2 || operation > 4 ||
	    take_field(&at, &left, &outcome, &outcome_len) ||
	    outcome_len < 5 || outcome_len > 2048 || left != 0 ||
	    memcmp(outcome, "PST\001\003", 5) != 0 ||
	    parse_status(outcome, outcome_len)) return -1;
	return 0;
}

/* TAP v1 proves a still-held target precommit request for one fresh seat nonce. */
static int parse_target_admission_probe(const u_char *record, size_t record_len) {
	const u_char *at = record, *field;
	size_t left = record_len;
	uint64_t remaining;
	if (record_len != 140 || memcmp(at, "TAP\001", 4) != 0) return -1;
	at += 4; left -= 4;
	if (take_bytes(&at, &left, 16, &field) || !bytes_nonzero(field, 16) ||
	    take_bytes(&at, &left, 16, &field) || !bytes_nonzero(field, 16) ||
	    take_bytes(&at, &left, 32, &field) || !bytes_nonzero(field, 32) ||
	    take_bytes(&at, &left, 32, &field) || !bytes_nonzero(field, 32) ||
	    take_bytes(&at, &left, 32, &field) || !bytes_nonzero(field, 32) ||
	    take_u64(&at, &left, &remaining) || remaining == 0 || remaining > INT64_MAX || left != 0)
		return -1;
	return 0;
}

/* SIC v1 authorizes only one checked inbox relay/controller binding. */
static int parse_seat_inbox_controller(const u_char *record, size_t record_len) {
	const u_char *at = record, *field;
	size_t left = record_len, field_len;
	uint16_t key_len;
	uint32_t uid, pid;
	uint64_t generation, start;
	if (record_len < 5 || record_len > 4096 || memcmp(at, "SIC\001\273", 5) != 0) return -1;
	at += 5; left -= 5;
	if (take_bytes(&at, &left, 16, &field) || !bytes_nonzero(field, 16) ||
	    take_bytes(&at, &left, 16, &field) || !bytes_nonzero(field, 16) ||
	    take_bytes(&at, &left, 32, &field) || !bytes_nonzero(field, 32) ||
	    take_bytes(&at, &left, 32, &field) || !bytes_nonzero(field, 32) ||
	    take_u16(&at, &left, &key_len) || key_len == 0 || key_len > 512 ||
	    take_bytes(&at, &left, key_len, &field) ||
	    take_u64(&at, &left, &generation) || generation == 0 ||
	    take_field(&at, &left, &field, &field_len) || field_len == 0 || field_len > 512 ||
	    take_field(&at, &left, &field, &field_len) || field_len == 0 || field_len > 512 ||
	    take_u32(&at, &left, &uid) || uid != 1000 ||
	    take_u32(&at, &left, &pid) || pid == 0 || pid > INT_MAX ||
	    take_u64(&at, &left, &start) || start == 0 ||
	    take_bytes(&at, &left, 32, &field) || !bytes_nonzero(field, 32) || left != 0) return -1;
	return 0;
}

/* SRC v1 binds one output-role dependency; it is not an approval or output capability. */
static int parse_seat_controller_role(const u_char *record, size_t record_len) {
	const u_char *at = record, *field;
	size_t left = record_len, field_len;
	uint16_t key_len;
	uint32_t uid, pid;
	uint64_t generation, start;
	u_char subpurpose, ticket_tag;
	if (record_len < 6 || record_len > 4096 || memcmp(at, "SRC\001\274", 5) != 0) return -1;
	at += 5; left -= 5;
	if (left == 0) return -1;
	subpurpose = *at++; --left;
	if (subpurpose < 1 || subpurpose > 3 ||
	    take_bytes(&at, &left, 16, &field) || !bytes_nonzero(field, 16) ||
	    take_u16(&at, &left, &key_len) || key_len == 0 || key_len > 512 ||
	    take_bytes(&at, &left, key_len, &field) ||
	    take_u64(&at, &left, &generation) || generation == 0) return -1;
	for (size_t index = 0; index < 3; ++index) {
		if (take_field(&at, &left, &field, &field_len) || field_len == 0 || field_len > 512) return -1;
	}
	if (take_u32(&at, &left, &uid) || uid != 1000 ||
	    take_u32(&at, &left, &pid) || pid == 0 || pid > INT_MAX ||
	    take_u64(&at, &left, &start) || start == 0 ||
	    take_bytes(&at, &left, 32, &field) || !bytes_nonzero(field, 32) ||
	    take_bytes(&at, &left, 32, &field) || !bytes_nonzero(field, 32) ||
	    take_bytes(&at, &left, 16, &field) || !bytes_nonzero(field, 16) ||
	    take_bytes(&at, &left, 32, &field) || !bytes_nonzero(field, 32) || left == 0) return -1;
	ticket_tag = *at++; --left;
	if (ticket_tag > 1 || (subpurpose == 2 && ticket_tag != 0) ||
	    (subpurpose != 2 && ticket_tag != 1)) return -1;
	if (ticket_tag == 1 && (take_bytes(&at, &left, 32, &field) || !bytes_nonzero(field, 32))) return -1;
	return left == 0 ? 0 : -1;
}

/* PUA v1 is a root-broker-only, unframed popup admission record. */
static int popup_fingerprint_ok(const u_char *value, size_t size) {
	size_t index;
	if (size != 50 || memcmp(value, "SHA256:", 7) != 0) return 0;
	for (index = 7; index < size; ++index) {
		u_char ch = value[index];
		if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
		    (ch >= '0' && ch <= '9') || ch == '+' || ch == '/')) return 0;
	}
	return 1;
}
static int parse_popup_admission(const u_char *record, size_t record_len) {
	const u_char *at = record, *field;
	size_t left = record_len, field_len;
	uint32_t uid;
	uint64_t pid, start, issued, admission_open_expires, reply_expires;
	if (left < 5 || left > MAX_PAYLOAD || memcmp(at, "PUA\001\267", 5) != 0) return -1;
	at += 5; left -= 5;
	if (take_bytes(&at, &left, 16, &field) || !bytes_nonzero(field, 16) ||
	    take_field(&at, &left, &field, &field_len) || field_len == 0 || field_len > 64 ||
	    take_field(&at, &left, &field, &field_len) || field_len != 32 ||
	    take_field(&at, &left, &field, &field_len) || field_len != 32 ||
	    take_field(&at, &left, &field, &field_len) || field_len < 2 || field_len > 108 ||
	    field[0] != 0 || !bytes_nonzero(field + 1, field_len - 1) ||
	    take_u32(&at, &left, &uid) || uid != 0 ||
	    take_u64(&at, &left, &pid) || pid == 0 || pid > INT32_MAX ||
	    take_u64(&at, &left, &start) || start == 0 ||
	    take_u64(&at, &left, &issued) || issued > INT64_MAX ||
	    take_u64(&at, &left, &admission_open_expires) ||
	    admission_open_expires > INT64_MAX || admission_open_expires <= issued ||
	    admission_open_expires - issued > UINT64_C(2000000000) ||
	    take_u64(&at, &left, &reply_expires) || reply_expires > INT64_MAX ||
	    reply_expires <= admission_open_expires ||
	    reply_expires - issued > UINT64_C(600000000000) ||
	    take_field(&at, &left, &field, &field_len) || field_len == 0 || field_len > 512 ||
	    take_field(&at, &left, &field, &field_len) || field_len != 32 ||
	    take_field(&at, &left, &field, &field_len) || field_len == 0 || field_len > 512 ||
	    take_field(&at, &left, &field, &field_len) || !popup_fingerprint_ok(field, field_len) ||
	    take_bytes(&at, &left, 32, &field) || !bytes_nonzero(field, 32) || left != 0) return -1;
	return 0;
}

/* SOB v1 is a separate, unframed seat observation record. */
static int parse_seat_observation(const u_char *record, size_t record_len) {
	const u_char *at = record, *field;
	size_t left = record_len, field_len;
	uint64_t sequence;
	u_char state;
	if (left < 5 || left > 2048 || memcmp(at, "SOB\001\266", 5) != 0) return -1;
	at += 5; left -= 5;
	if (take_bytes(&at, &left, 16, &field) || !bytes_nonzero(field, 16) ||
	    take_bytes(&at, &left, 16, &field) || !bytes_nonzero(field, 16) ||
	    take_bytes(&at, &left, 32, &field) || !bytes_nonzero(field, 32) ||
	    take_field(&at, &left, &field, &field_len) || field_len == 0 || field_len > 512 ||
	    take_field(&at, &left, &field, &field_len) || field_len != 32 ||
	    take_bytes(&at, &left, 32, &field) || !bytes_nonzero(field, 32) ||
	    take_u64(&at, &left, &sequence) || sequence == 0 || left != 1) return -1;
	state = *at;
	return state <= 2 ? 0 : -1;
}

/* SBP v1 binds a seat boot to one target preflight under its own broker namespace. */
static int parse_seat_boot_proof(const u_char *record, size_t record_len) {
	const u_char *at = record, *field;
	size_t left = record_len, field_len, index;
	if (left < 5 || left > 4096 || memcmp(at, "SBP\001\271", 5) != 0) return -1;
	at += 5; left -= 5;
	if (take_bytes(&at, &left, 16, &field) || !bytes_nonzero(field, 16) ||
	    take_bytes(&at, &left, 16, &field) || !bytes_nonzero(field, 16) ||
	    take_bytes(&at, &left, 32, &field) || !bytes_nonzero(field, 32)) return -1;
	for (index = 0; index < 4; ++index) {
		if (take_field(&at, &left, &field, &field_len) ||
		    field_len == 0 || field_len > 512) return -1;
	}
	for (index = 0; index < 2; ++index) {
		if (take_field(&at, &left, &field, &field_len) ||
		    field_len != 32 || !bytes_nonzero(field, 32)) return -1;
	}
	return left == 0 ? 0 : -1;
}
#endif
/* A hardware approval signs a distinct PAP v1 record bound to the target challenge digest. */
#if defined(PRIVILEGE_BINARY_SIGN) || defined(PRIVILEGE_BINARY_VERIFY)
static int parse_approval(const u_char *record, size_t record_len, uint8_t purpose) {
	const u_char *at = record, *field;
	size_t left = record_len, field_len;
	uint32_t version;
	if ((purpose != 4 && purpose != 7 && purpose != 9) || left < 4 || left > MAX_PAYLOAD ||
	    memcmp(at, purpose == 4 ? "PAP\001" : purpose == 7 ? "PAP\002" : "PAP\004", 4) != 0) return -1;
	at += 4; left -= 4;
	if (take_u32(&at, &left, &version) || version != (purpose == 4 ? 1U : purpose == 7 ? 2U : 4U) ||
	    take_bytes(&at, &left, 16, &field) || (purpose != 4 && !bytes_nonzero(field, 16)) ||
	    take_bytes(&at, &left, 16, &field) || (purpose != 4 && !bytes_nonzero(field, 16)) ||
	    take_bytes(&at, &left, 32, &field) || (purpose != 4 && !bytes_nonzero(field, 32)) ||
	    take_field(&at, &left, &field, &field_len) || field_len == 0 || (purpose == 9 && field_len > 512) ||
	    memchr(field, '\0', field_len) != NULL ||
	    take_bytes(&at, &left, 32, &field) || left != 0) return -1;
	return 0;
}
#endif
#if defined(PRIVILEGE_BINARY_SIGN) || defined(PRIVILEGE_BINARY_VERIFY) || defined(PRIVILEGE_BINARY_BROKER)
static int utf8_ok(const u_char *text, size_t size);
static int field_ok(const u_char *value, size_t size, int required) {
	return size <= MAX_PAYLOAD && (!required || size != 0) && memchr(value, '\0', size) == NULL;
}
static int utf8_ok(const u_char *text, size_t size) {
	size_t at = 0;
	while (at < size) {
		u_char lead = text[at++]; unsigned int cp, minimum; size_t trailing;
		if (lead < 0x80) continue;
		if (lead >= 0xc2 && lead <= 0xdf) { cp = lead & 0x1f; minimum = 0x80; trailing = 1; }
		else if (lead >= 0xe0 && lead <= 0xef) { cp = lead & 0x0f; minimum = 0x800; trailing = 2; }
		else if (lead >= 0xf0 && lead <= 0xf4) { cp = lead & 0x07; minimum = 0x10000; trailing = 3; }
		else return 0;
		if (trailing > size - at) return 0;
		while (trailing-- != 0) { if ((text[at] & 0xc0) != 0x80) return 0; cp = (cp << 6) | (text[at++] & 0x3f); }
		if (cp < minimum || (cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff) return 0;
	}
	return 1;
}
static int text_field_ok(const u_char *value, size_t size) {
	return field_ok(value, size, 1) && utf8_ok(value, size);
}
static int validate_display(const u_char *const *argv, const size_t *length, size_t argc) {
	u_char display[DISPLAY_LIMIT]; size_t index, rendered = 0, displayed = 0;
	for (index = 0; index < argc; ++index) {
		size_t copied;
		if (!utf8_ok(argv[index], length[index])) return -1;
		if (index != 0) {
			if (rendered == MAX_RENDERED) return -1;
			if (displayed < sizeof(display)) display[displayed++] = ' ';
			++rendered;
		}
		if (length[index] > MAX_RENDERED - rendered) return -1;
		copied = length[index]; if (copied > sizeof(display) - displayed) copied = sizeof(display) - displayed;
		/* INVARIANT: copied bytes fit inside the fixed display prefix. */
		memcpy(display + displayed, argv[index], copied);
		displayed += copied; rendered += length[index];
	}
	return utf8_ok(display, displayed) ? 0 : -1;
}
#endif
#if defined(PRIVILEGE_BINARY_VERIFY) || defined(PRIVILEGE_BINARY_BROKER)
static int purpose_for(const char *name, uint8_t *out) {
	if (!strcmp(name, "challenge")) *out = 1; else if (!strcmp(name, "origin")) *out = 2;
	else if (!strcmp(name, "route")) *out = 3; else if (!strcmp(name, "approval")) *out = 4;
	else if (!strcmp(name, "status")) *out = 5;
	else if (!strcmp(name, "challenge-v2")) *out = 6;
	else if (!strcmp(name, "approval-v2")) *out = 7;
	else if (!strcmp(name, "challenge-v4")) *out = 8;
	else if (!strcmp(name, "approval-v4")) *out = 9;
	else if (!strcmp(name, "seat-observation-v1")) *out = 0xb6;
	else if (!strcmp(name, "popup-admission-v1")) *out = 0xb7;
	else if (!strcmp(name, "target-exchange-result-v1")) *out = 0xb8;
	else if (!strcmp(name, "seat-boot-proof-v1")) *out = 0xb9;
	else if (!strcmp(name, "target-admission-probe-v1")) *out = 0xba;
	else if (!strcmp(name, "seat-inbox-controller-v1")) *out = 0xbb;
	else if (!strcmp(name, "seat-output-role-v1")) *out = 0xbc;
	else return -1;
	return 0;
}
#endif
static const char *namespace_for(uint8_t purpose) {
	switch (purpose) { case 1: return "omarchy-privilege-challenge-v1"; case 2: return "omarchy-privilege-origin-v1"; case 3: return "omarchy-privilege-route-v1"; case 4: return "omarchy-privilege-approval-v1"; case 5: return "omarchy-privilege-status-v1"; case 6: return "omarchy-privilege-challenge-v2"; case 7: return "omarchy-privilege-approval-v2"; case 8: return "omarchy-privilege-challenge-v4"; case 9: return "omarchy-privilege-approval-v4"; case 0xb6: return "omarchy-privilege-seat-observation-v1"; case 0xb7: return "omarchy-privilege-popup-admission-v1"; case 0xb8: return "omarchy-privilege-target-exchange-result-v1"; case 0xb9: return "omarchy-privilege-seat-boot-proof-v1"; case 0xba: return "omarchy-privilege-target-admission-probe-v1"; case 0xbb: return "omarchy-privilege-seat-inbox-controller-v1"; case 0xbc: return "omarchy-privilege-seat-output-role-v1"; default: return NULL; }
}

#if defined(PRIVILEGE_BINARY_SIGN) || defined(PRIVILEGE_BINARY_VERIFY) || defined(PRIVILEGE_BINARY_BROKER)
/* Decode every canonical challenge field before admission, PIN, or key access. */
static int parse_challenge(const u_char *frame, size_t frame_len, uint8_t expected) {
	const u_char *at, *field, *argv[MAX_ARGS]; size_t left, field_len, argv_len[MAX_ARGS], index, total = 0;
	uint32_t payload, version, value, argc, key_count; uint64_t ignored;
	const u_char *keys[MAX_ALLOWED_KEYS], *previous = NULL; size_t key_len[MAX_ALLOWED_KEYS], previous_len = 0;
	const int onward = expected == 6 || expected == 8;
	if (frame_len < 4) return -1;
	at = frame; left = frame_len;
	if (take_u32(&at, &left, &payload) || payload > MAX_PAYLOAD || payload != left ||
	    take_u32(&at, &left, &version) || version != (expected == 8 ? 4U : onward ? 2U : 1U) ||
	    left < 1 || *at++ != expected) return -1;
	--left;
	if (take_bytes(&at, &left, 16, &field) ||
	    (onward && !bytes_nonzero(field, 16)) ||
	    take_bytes(&at, &left, 32, &field) ||
	    (onward && !bytes_nonzero(field, 32)) ||
	    take_field(&at, &left, &field, &field_len) ||
	    (onward ? field_len == 0 || field_len > MAX_PAYLOAD : !field_ok(field, field_len, 1)) || take_u64(&at, &left, &ignored) ||
	    take_bytes(&at, &left, 16, &field) ||
	    (onward && !bytes_nonzero(field, 16)) ||
	    take_u64(&at, &left, &ignored) || ignored > INT64_MAX) return -1;
	for (index = 0; index < 3; ++index) if (take_field(&at, &left, &field, &field_len) || !field_ok(field, field_len, 1)) return -1;
	if (take_u32(&at, &left, &value) || (onward && value == 0) ||
	    take_u32(&at, &left, &value) || value == 0 || value > INT_MAX ||
	    take_u64(&at, &left, &ignored) || take_u32(&at, &left, &value)) return -1;
	if (expected == 8) {
		if (take_u32(&at, &left, &key_count) || key_count == 0 || key_count > MAX_ALLOWED_KEYS) return -1;
		for (index = 0; index < key_count; ++index) {
			if (take_field(&at, &left, &keys[index], &key_len[index]) || key_len[index] == 0 || key_len[index] > 512 ||
			    !field_ok(keys[index], key_len[index], 1)) return -1;
			if (previous != NULL) {
				size_t common = previous_len < key_len[index] ? previous_len : key_len[index];
				int order = memcmp(previous, keys[index], common);
				if (order > 0 || (order == 0 && previous_len >= key_len[index])) return -1;
			}
			previous = keys[index]; previous_len = key_len[index];
		}
		if (take_field(&at, &left, &field, &field_len)) return -1;
		for (index = 0; index < key_count; ++index) if (key_len[index] == field_len && memcmp(keys[index], field, field_len) == 0) break;
		if (index == key_count) return -1;
		if (take_field(&at, &left, &field, &field_len) || !field_ok(field, field_len, 1)) return -1;
	} else {
		for (index = 0; index < 2; ++index) if (take_field(&at, &left, &field, &field_len) || !field_ok(field, field_len, 1)) return -1;
	}
	if (onward && take_bytes(&at, &left, 32, &field)) return -1;
	if (take_u32(&at, &left, &argc) || argc == 0 || argc > MAX_ARGS) return -1;
	for (index = 0; index < argc; ++index) { if (take_field(&at, &left, &argv[index], &argv_len[index]) || !field_ok(argv[index], argv_len[index], 0) || argv_len[index] > MAX_ARG_BYTES || argv_len[index] > MAX_ARG_TOTAL - total) return -1; total += argv_len[index]; }
	if (take_field(&at, &left, &field, &field_len) || !text_field_ok(field, field_len) ||
	    take_field(&at, &left, &field, &field_len) || !field_ok(field, field_len, 1) ||
	    take_field(&at, &left, &field, &field_len) || !text_field_ok(field, field_len) ||
	    take_field(&at, &left, &field, &field_len) || field_len == 0 || field_len > MAX_PAYLOAD) return -1;
	if (left < 1 || *at++ != 0) return -1;
	--left;
	if (take_field(&at, &left, &field, &field_len) || !field_ok(field, field_len, 1) || take_u32(&at, &left, &value) || left != 0) return -1;
	return validate_display(argv, argv_len, argc);
}
#endif

static int write_all(const u_char *data, size_t length) { ssize_t count; while (length != 0) { count = write(STDOUT_FILENO, data, length); if (count == -1 && errno == EINTR) continue; if (count <= 0) return -1; data += count; length -= (size_t)count; } return 0; }

#ifdef PRIVILEGE_BINARY_VERIFY
static int parse_input(const u_char *raw, size_t raw_len, struct input *out) {
	const u_char *at = raw; size_t left = raw_len;
	if (left < 6 || memcmp(at, "PVRQ", 4) || at[4] != 1) return -1;
	out->purpose = at[5]; at += 6; left -= 6;
	return take_field(&at, &left, &out->key, &out->key_len) || take_field(&at, &left, &out->record, &out->record_len) || take_field(&at, &left, &out->signature, &out->signature_len) || left != 0 || out->key_len == 0 || out->record_len == 0 || out->signature_len == 0 ? -1 : 0;
}
static int put_length(u_char output[4], size_t size) { if (size > UINT32_MAX) return -1; output[0] = size >> 24; output[1] = size >> 16; output[2] = size >> 8; output[3] = size; return 0; }
static int approval_flags_reject(const struct sshkey *key, const struct sshkey_sig_details *details, int touch) {
	uint8_t required = SSH_SK_USER_PRESENCE_REQD;
	if (!touch) required |= SSH_SK_USER_VERIFICATION_REQD;
	return !sshkey_is_sk(key) || key->sk_application == NULL || strcmp(key->sk_application, APPROVAL_SK_APPLICATION) || details == NULL || (details->sk_flags & required) != required;
}
static int verify(const char *role, const char *purpose_name, int touch) {
	u_char *raw = NULL, length[4]; size_t raw_len = 0; struct input input; struct sshbuf *sig = NULL, *record = NULL; struct sshkey *expected = NULL, *actual = NULL; struct sshkey_sig_details *details = NULL; const char *space; uint8_t purpose; int result = -1;
 if (purpose_for(purpose_name, &purpose) || read_all(&raw, &raw_len, MAX_VERIFY_REQUEST) || parse_input(raw, raw_len, &input) || input.purpose != purpose || (!strcmp(role, "broker") && purpose == 2 && parse_origin(input.record, input.record_len)) || (!strcmp(role, "broker") && purpose == 5 && parse_status(input.record, input.record_len)) || (!strcmp(role, "broker") && (purpose == 6 || purpose == 8) && parse_challenge(input.record, input.record_len, purpose)) || (!strcmp(role, "broker") && purpose == 0xb6 && parse_seat_observation(input.record, input.record_len)) || (!strcmp(role, "broker") && purpose == 0xb7 && parse_popup_admission(input.record, input.record_len)) || (!strcmp(role, "broker") && purpose == 0xb8 && parse_target_exchange_result(input.record, input.record_len)) || (!strcmp(role, "broker") && purpose == 0xb9 && parse_seat_boot_proof(input.record, input.record_len)) || (!strcmp(role, "broker") && purpose == 0xba && parse_target_admission_probe(input.record, input.record_len)) || (!strcmp(role, "broker") && purpose == 0xbb && parse_seat_inbox_controller(input.record, input.record_len)) || (!strcmp(role, "broker") && purpose == 0xbc && parse_seat_controller_role(input.record, input.record_len)) || (!strcmp(role, "approval") && ((purpose != 4 && purpose != 7 && purpose != 9) || parse_approval(input.record, input.record_len, purpose))) || (space = namespace_for(purpose)) == NULL || (sig = sshbuf_from(input.signature, input.signature_len)) == NULL || (record = sshbuf_from(input.record, input.record_len)) == NULL || sshkey_from_blob(input.key, input.key_len, &expected) || sshsig_verifyb(sig, record, space, &actual, &details) || !sshkey_equal_public(expected, actual)) goto done;
	if ((!strcmp(role, "approval") && ((purpose != 4 && purpose != 7 && purpose != 9) || approval_flags_reject(expected, details, touch))) || (!strcmp(role, "broker") && (purpose == 4 || purpose == 7 || purpose == 9 || sshkey_is_sk(expected))) || (strcmp(role, "approval") && strcmp(role, "broker")) || put_length(length, input.key_len) || write_all((const u_char *)"PVFY\001", 5) || write_all(&purpose, 1) || write_all(length, 4) || write_all(input.key, input.key_len) || put_length(length, input.record_len) || write_all(length, 4) || write_all(input.record, input.record_len)) goto done;
	result = 0;
done: sshkey_sig_details_free(details); sshkey_free(actual); sshkey_free(expected); sshbuf_free(record); sshbuf_free(sig); if (raw != NULL) freezero(raw, raw_len); return result;
}
#endif

#if defined(PRIVILEGE_BINARY_SIGN) || defined(PRIVILEGE_BINARY_BROKER)
enum diagnostic_stage {
	DIAGNOSTIC_PARSE = 1,
	DIAGNOSTIC_PROVIDER = 2,
	DIAGNOSTIC_ADMISSION = 3,
	DIAGNOSTIC_PIN = 4,
	DIAGNOSTIC_KEY_LOAD = 5,
	DIAGNOSTIC_KEY_TYPE = 6,
	DIAGNOSTIC_SIGN = 7,
	DIAGNOSTIC_OUTPUT = 8,
};

static void emit_diagnostic(int fd, uint8_t stage, int error) {
	u_char record[9];
	uint32_t encoded = (uint32_t)error;
	if (fd != 5) return;
	record[0] = 'P'; record[1] = 'H'; record[2] = 'D'; record[3] = 1; record[4] = stage;
	record[5] = (u_char)(encoded >> 24); record[6] = (u_char)(encoded >> 16);
	record[7] = (u_char)(encoded >> 8); record[8] = (u_char)encoded;
	(void)write(fd, record, sizeof(record));
}

static int sign_message(const char *key_path, const char *provider, const char *pin,
    const u_char *frame, size_t frame_len, uint8_t purpose, int approval, int diagnostic, int touch) {
	struct sshkey *key = NULL; struct sshbuf *message = NULL, *signature = NULL; int error, result = -1;
	if ((error = sshkey_load_private(key_path, pin, &key, NULL)) != 0) {
		emit_diagnostic(diagnostic, DIAGNOSTIC_KEY_LOAD, error); goto done;
	}
	if ((approval && (!sshkey_is_sk(key) || key->sk_application == NULL ||
	    strcmp(key->sk_application, APPROVAL_SK_APPLICATION))) || (!approval && sshkey_is_sk(key))) {
		emit_diagnostic(diagnostic, DIAGNOSTIC_KEY_TYPE, SSH_ERR_INVALID_ARGUMENT); goto done;
	}
	if (approval) key->sk_flags = touch ? SSH_SK_USER_PRESENCE_REQD : (SSH_SK_USER_PRESENCE_REQD | SSH_SK_USER_VERIFICATION_REQD);
	if ((message = sshbuf_from(frame, frame_len)) == NULL) {
		emit_diagnostic(diagnostic, DIAGNOSTIC_SIGN, SSH_ERR_ALLOC_FAIL); goto done;
	}
	if ((error = sshsig_signb(key, NULL, provider, pin, message, namespace_for(purpose),
	    &signature, NULL, NULL)) != 0) {
		emit_diagnostic(diagnostic, DIAGNOSTIC_SIGN, error); goto done;
	}
	if (write_all(sshbuf_ptr(signature), sshbuf_len(signature))) {
		emit_diagnostic(diagnostic, DIAGNOSTIC_OUTPUT, SSH_ERR_SYSTEM_ERROR); goto done;
	}
	result = 0;
done: sshbuf_free(signature); sshbuf_free(message); sshkey_free(key); return result;
}
#endif
#ifdef PRIVILEGE_BINARY_SIGN
static int parse_fd(const char *text, int *out) { const char *error = NULL; long long value = strtonum(text, 3, INT_MAX, &error); if (error != NULL) return -1; *out = (int)value; return 0; }
static int parse_diagnostic_fd(const char *text, int *out) { return parse_fd(text, out) || *out != 5 ? -1 : 0; }
static int consume_admission(int fd) { u_char value[2]; ssize_t count; if (fd < 3) return -1; do { count = read(fd, value, 2); } while (count == -1 && errno == EINTR); return count == 1 && value[0] == 'A' ? 0 : -1; }
static int read_pin(int fd, char **out) { char *pin; ssize_t count; if (fd < 3 || (pin = calloc(1, 1026)) == NULL) return -1; do { count = read(fd, pin, 1025); } while (count == -1 && errno == EINTR); if (count <= 0 || count > 1024 || memchr(pin, '\0', (size_t)count) != NULL) { freezero(pin, 1026); return -1; } pin[count] = '\0'; *out = pin; return 0; }
#ifdef PRIVILEGE_PROOF_PROVIDER
static int ends_dummy(const char *value) { const char suffix[] = "/regress/misc/sk-dummy/sk-dummy.so"; size_t len = strlen(value); return len >= sizeof(suffix) - 1 && !strcmp(value + len - (sizeof(suffix) - 1), suffix); }
#endif
static int sign_approval(const char *name, const char *key, const char *requested, int admission, int pin_fd, int diagnostic, int touch) { u_char *frame = NULL, purpose; size_t frame_len = 0; char *pin = NULL; const char *provider = NULL; int result = -1; if (!strcmp(name, "approval")) purpose = 4; else if (!strcmp(name, "approval-v2")) purpose = 7; else if (!strcmp(name, "approval-v4")) purpose = 9; else { emit_diagnostic(diagnostic, DIAGNOSTIC_PARSE, 0); goto done; } if (read_all(&frame, &frame_len, MAX_WIRE) || parse_approval(frame, frame_len, purpose)) { emit_diagnostic(diagnostic, DIAGNOSTIC_PARSE, 0); goto done; }
#ifdef PRIVILEGE_PROOF_PROVIDER
	if (!ends_dummy(requested)) { emit_diagnostic(diagnostic, DIAGNOSTIC_PROVIDER, 0); goto done; }
	provider = requested;
#else
	if (strcmp(requested, "builtin")) { emit_diagnostic(diagnostic, DIAGNOSTIC_PROVIDER, 0); goto done; }
	provider = "internal";
#endif
	if (consume_admission(admission)) { emit_diagnostic(diagnostic, DIAGNOSTIC_ADMISSION, 0); goto done; }
	if (touch) { if ((pin = calloc(1, 1)) == NULL) { emit_diagnostic(diagnostic, DIAGNOSTIC_PIN, SSH_ERR_ALLOC_FAIL); goto done; } }
	else if (read_pin(pin_fd, &pin)) { emit_diagnostic(diagnostic, DIAGNOSTIC_PIN, 0); goto done; }
	result = sign_message(key, provider, pin, frame, frame_len, purpose, 1, diagnostic, touch);
done: if (pin != NULL) freezero(pin, strlen(pin)); if (frame != NULL) freezero(frame, frame_len); return result; }
#endif
#ifdef PRIVILEGE_BINARY_BROKER
static int sign_broker(const char *name, const char *key) { u_char *frame = NULL, purpose; size_t frame_len = 0; int result = -1; if (purpose_for(name, &purpose) || purpose == 4 || purpose == 7 || purpose == 9 || read_all(&frame, &frame_len, MAX_WIRE) || (purpose == 2 ? parse_origin(frame, frame_len) : purpose == 5 ? parse_status(frame, frame_len) : purpose == 0xb6 ? parse_seat_observation(frame, frame_len) : purpose == 0xb7 ? parse_popup_admission(frame, frame_len) : purpose == 0xb8 ? parse_target_exchange_result(frame, frame_len) : purpose == 0xb9 ? parse_seat_boot_proof(frame, frame_len) : purpose == 0xba ? parse_target_admission_probe(frame, frame_len) : purpose == 0xbb ? parse_seat_inbox_controller(frame, frame_len) : purpose == 0xbc ? parse_seat_controller_role(frame, frame_len) : parse_challenge(frame, frame_len, purpose))) goto done; result = sign_message(key, NULL, NULL, frame, frame_len, purpose, 0, -1, 0); done: if (frame != NULL) freezero(frame, frame_len); return result; }
#endif

#if defined(PRIVILEGE_BINARY_VERIFY) || defined(PRIVILEGE_BINARY_SIGN)
static int verification_mode(const char *text, int *touch) {
	if (!strcmp(text, "touch")) { *touch = 1; return 0; }
	if (!strcmp(text, "pin")) { *touch = 0; return 0; }
	return -1;
}
#endif

int main(int argc, char **argv) {
	if (argc == 2 && !strcmp(argv[1], "--capabilities")) {
#ifdef PRIVILEGE_PROOF_PROVIDER
		return printf("{\"version\":1,\"proof_provider\":true,\"offline_verify\":true}\n") < 0;
#else
		return printf("{\"version\":1,\"proof_provider\":false,\"offline_verify\":true}\n") < 0;
#endif
	}
#ifdef PRIVILEGE_BINARY_VERIFY
	if (argc == 5 && !strcmp(argv[1], "--role") && !strcmp(argv[3], "--purpose")) return verify(argv[2], argv[4], 0) ? 1 : 0;
	if (argc == 7 && !strcmp(argv[1], "--role") && !strcmp(argv[3], "--purpose") && !strcmp(argv[5], "--verification")) { int touch; if (verification_mode(argv[6], &touch)) return 64; return verify(argv[2], argv[4], touch) ? 1 : 0; }
#endif
#ifdef PRIVILEGE_BINARY_BROKER
	if (argc == 5 && !strcmp(argv[1], "--purpose") && !strcmp(argv[3], "--key")) return sign_broker(argv[2], argv[4]) ? 1 : 0;
#endif
#ifdef PRIVILEGE_BINARY_SIGN
	if ((argc == 11 || argc == 13 || argc == 15) && !strcmp(argv[1], "--purpose") && !strcmp(argv[3], "--handle") && !strcmp(argv[5], "--provider") && !strcmp(argv[7], "--admission-fd") && !strcmp(argv[9], "--pin-fd")) {
		int admission, pin, diagnostic = -1, touch = 0;
		if (parse_fd(argv[8], &admission) || parse_fd(argv[10], &pin)) return 64;
		if (argc == 11) return sign_approval(argv[2], argv[4], argv[6], admission, pin, -1, 0) ? 1 : 0;
		if (argc == 13 && !strcmp(argv[11], "--diagnostic-fd")) { if (parse_diagnostic_fd(argv[12], &diagnostic)) return 64; return sign_approval(argv[2], argv[4], argv[6], admission, pin, diagnostic, 0) ? 1 : 0; }
		if (argc == 13 && !strcmp(argv[11], "--verification")) { if (verification_mode(argv[12], &touch)) return 64; return sign_approval(argv[2], argv[4], argv[6], admission, pin, -1, touch) ? 1 : 0; }
		if (argc == 15 && !strcmp(argv[11], "--diagnostic-fd") && !strcmp(argv[13], "--verification")) { if (parse_diagnostic_fd(argv[12], &diagnostic) || verification_mode(argv[14], &touch)) return 64; return sign_approval(argv[2], argv[4], argv[6], admission, pin, diagnostic, touch) ? 1 : 0; }
	}
#endif
	return 64;
}
