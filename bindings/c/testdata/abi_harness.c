/*
 * Calls every noli_mesh_* export through the published header, as a native
 * host would: argument validation, every error path reachable without a
 * tailnet, handle lifetime (double close, stale handle, no reuse), error
 * buffer truncation and JSON ownership.
 *
 * usage: abi_harness <private scratch dir> [--live]
 * --live additionally enables the node against Tailscale's real control
 * plane and waits for needs_login with an auth URL, then signs in again
 * and disconnects. It never completes a login.
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE

#include "noli_mesh.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

static void sleep_100ms(void) {
	struct timespec delay = {0, 100000000L};
	nanosleep(&delay, NULL);
}

static int failures;

#define CHECK(cond, what)                                                        \
	do {                                                                         \
		if (!(cond)) {                                                           \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, what);       \
			failures++;                                                          \
		}                                                                        \
	} while (0)

#define EXPECT(call, want)                                                       \
	do {                                                                         \
		int32_t got_ = (call);                                                   \
		if (got_ != (want)) {                                                    \
			fprintf(stderr, "FAIL %s:%d: %s returned %d, want %d (%s)\n",       \
			        __FILE__, __LINE__, #call, got_, (want), err);              \
			failures++;                                                          \
		}                                                                        \
	} while (0)

static const char *unknown_id = "0000000000000000000000000000000000000000000000000000000000000001";
static const char *upper_id = "ABCDEF0000000000000000000000000000000000000000000000000000000001";

static int contains(const char *haystack, const char *needle) {
	return haystack != NULL && strstr(haystack, needle) != NULL;
}

/* Copies the JSON string value of `key` (first occurrence) into out. */
static void json_string(const char *json, const char *key, char *out, size_t size) {
	char pattern[64];
	snprintf(pattern, sizeof pattern, "\"%s\":\"", key);
	out[0] = 0;
	const char *start = json ? strstr(json, pattern) : NULL;
	if (start == NULL) return;
	start += strlen(pattern);
	const char *end = strchr(start, '"');
	if (end == NULL || (size_t)(end - start) >= size) return;
	memcpy(out, start, (size_t)(end - start));
	out[end - start] = 0;
}

static char err[256];

/*
 * Test keystore. It models a platform keystore's contract, not its
 * cryptography: the "wrapped" bytes are a random token that the keystore maps
 * back to the data key. Real hosts encrypt with Keychain/Keystore keys.
 */
struct test_key {
	int used;
	char generation[65];
	uint8_t token[16];
	uint8_t key[NOLI_MESH_DATA_KEY_LEN];
};
struct test_keystore {
	int locked;
	int prune_locked; /* only prune fails: a failure after earlier calls succeeded */
	int calls;
	struct test_key keys[8];
};

static void random_bytes(uint8_t *out, size_t len) {
	FILE *f = fopen("/dev/urandom", "rb");
	if (f == NULL || fread(out, 1, len, f) != len) abort();
	fclose(f);
}

static int key_count(const struct test_keystore *ks) {
	int n = 0;
	for (int i = 0; i < 8; i++) n += ks->keys[i].used;
	return n;
}

static int32_t test_wrap(void *context, const char *generation, const uint8_t *data_key, size_t data_key_len,
                         uint8_t *out, size_t out_capacity, size_t *out_len) {
	struct test_keystore *ks = context;
	ks->calls++;
	if (ks->locked) return NOLI_MESH_KEY_LOCKED;
	if (data_key_len != NOLI_MESH_DATA_KEY_LEN || out_capacity < 16 || strlen(generation) != 32) return NOLI_MESH_KEY_UNAVAILABLE;
	struct test_key *slot = NULL;
	for (int i = 0; i < 8 && slot == NULL; i++)
		if (ks->keys[i].used && strcmp(ks->keys[i].generation, generation) == 0) slot = &ks->keys[i];
	for (int i = 0; i < 8 && slot == NULL; i++)
		if (!ks->keys[i].used) slot = &ks->keys[i];
	if (slot == NULL) return NOLI_MESH_KEY_UNAVAILABLE;
	slot->used = 1;
	snprintf(slot->generation, sizeof slot->generation, "%s", generation);
	random_bytes(slot->token, sizeof slot->token);
	memcpy(slot->key, data_key, data_key_len);
	memcpy(out, slot->token, sizeof slot->token);
	*out_len = sizeof slot->token;
	return NOLI_MESH_KEY_OK;
}

static int32_t test_unwrap(void *context, const char *generation, const uint8_t *wrapped, size_t wrapped_len,
                           uint8_t *out, size_t out_capacity, size_t *out_len) {
	struct test_keystore *ks = context;
	ks->calls++;
	if (ks->locked) return NOLI_MESH_KEY_LOCKED;
	for (int i = 0; i < 8; i++) {
		struct test_key *k = &ks->keys[i];
		if (k->used && strcmp(k->generation, generation) == 0) {
			if (wrapped_len != sizeof k->token || memcmp(wrapped, k->token, sizeof k->token) != 0) return NOLI_MESH_KEY_MISSING;
			if (out_capacity < sizeof k->key) return NOLI_MESH_KEY_UNAVAILABLE;
			memcpy(out, k->key, sizeof k->key);
			*out_len = sizeof k->key;
			return NOLI_MESH_KEY_OK;
		}
	}
	return NOLI_MESH_KEY_MISSING;
}

static int32_t test_count(void *context, const char *except, uint32_t *out_count) {
	struct test_keystore *ks = context;
	ks->calls++;
	if (ks->locked) return NOLI_MESH_KEY_LOCKED;
	*out_count = 0;
	for (int i = 0; i < 8; i++)
		if (ks->keys[i].used && strcmp(ks->keys[i].generation, except) != 0) (*out_count)++;
	return NOLI_MESH_KEY_OK;
}

static int32_t test_prune(void *context, const char *keep, uint32_t *out_removed) {
	struct test_keystore *ks = context;
	ks->calls++;
	if (ks->locked || ks->prune_locked) return NOLI_MESH_KEY_LOCKED;
	*out_removed = 0;
	for (int i = 0; i < 8; i++) {
		if (ks->keys[i].used && strcmp(ks->keys[i].generation, keep) != 0) {
			memset(&ks->keys[i], 0, sizeof ks->keys[i]);
			(*out_removed)++;
		}
	}
	return NOLI_MESH_KEY_OK;
}

static struct test_keystore keystore;
static const noli_mesh_key_protector protector = {&keystore, test_wrap, test_unwrap, test_count, test_prune};
/* A separate namespace for the second directory: one namespace backs one
 * state directory, because prune deletes every other generation. */
static struct test_keystore other_keystore;
static const noli_mesh_key_protector other_protector = {&other_keystore, test_wrap, test_unwrap, test_count, test_prune};

static int write_file(const char *path, const char *content) {
	FILE *f = fopen(path, "wb");
	if (f == NULL) return -1;
	size_t n = fwrite(content, 1, strlen(content), f);
	return fclose(f) == 0 && n == strlen(content) ? 0 : -1;
}

static void status_field(noli_mesh_handle h, const char *key, char *out, size_t size) {
	char *json = NULL;
	EXPECT(noli_mesh_status(h, &json, err, sizeof err), NOLI_MESH_OK);
	json_string(json, key, out, size);
	noli_mesh_string_free(json);
}

static int prefix_bits(const struct sockaddr *mask) {
	const unsigned char *bytes;
	size_t len;
	if (mask == NULL) return -1;
	if (mask->sa_family == AF_INET) {
		bytes = (const unsigned char *)&((const struct sockaddr_in *)mask)->sin_addr;
		len = 4;
	} else if (mask->sa_family == AF_INET6) {
		bytes = (const unsigned char *)&((const struct sockaddr_in6 *)mask)->sin6_addr;
		len = 16;
	} else {
		return -1;
	}
	int bits = 0;
	for (size_t i = 0; i < len; i++)
		for (int b = 7; b >= 0; b--)
			if (bytes[i] & (1 << b)) bits++;
	return bits;
}

/* Builds an Android-style network report from this device's real interfaces
 * (getifaddrs), as the Kotlin adapter does from java.net.NetworkInterface. The
 * default interface is the first up, non-loopback interface with IPv4. */
static char *device_network(void) {
	struct ifaddrs *list = NULL;
	if (getifaddrs(&list) != 0) return NULL;
	size_t cap = 65536, len = 0;
	char *out = malloc(cap), def[IF_NAMESIZE + 1] = "";
	char names[64][IF_NAMESIZE + 1];
	int count = 0;
	len += snprintf(out + len, cap - len, "{\"interfaces\":[");
	for (struct ifaddrs *a = list; a != NULL; a = a->ifa_next) {
		int seen = 0;
		for (int i = 0; i < count; i++) seen |= strcmp(names[i], a->ifa_name) == 0;
		if (seen || count == 64 || if_nametoindex(a->ifa_name) == 0) continue;
		snprintf(names[count++], IF_NAMESIZE + 1, "%s", a->ifa_name);
		unsigned flags = a->ifa_flags;
		len += snprintf(out + len, cap - len,
		                "%s{\"name\":\"%s\",\"index\":%u,\"mtu\":1500,\"up\":%s,\"broadcast\":%s,\"loopback\":%s,\"point_to_point\":%s,\"multicast\":%s,\"addrs\":[",
		                count > 1 ? "," : "", a->ifa_name, if_nametoindex(a->ifa_name), (flags & IFF_UP) ? "true" : "false",
		                (flags & IFF_BROADCAST) ? "true" : "false", (flags & IFF_LOOPBACK) ? "true" : "false",
		                (flags & IFF_POINTOPOINT) ? "true" : "false", (flags & IFF_MULTICAST) ? "true" : "false");
		int first = 1;
		for (struct ifaddrs *b = list; b != NULL; b = b->ifa_next) {
			if (strcmp(b->ifa_name, a->ifa_name) != 0 || b->ifa_addr == NULL) continue;
			char text[INET6_ADDRSTRLEN];
			int family = b->ifa_addr->sa_family, bits = prefix_bits(b->ifa_netmask);
			const void *src = family == AF_INET ? (const void *)&((struct sockaddr_in *)b->ifa_addr)->sin_addr
			                                    : (const void *)&((struct sockaddr_in6 *)b->ifa_addr)->sin6_addr;
			if ((family != AF_INET && family != AF_INET6) || bits < 0 || inet_ntop(family, src, text, sizeof text) == NULL) continue;
			len += snprintf(out + len, cap - len, "%s\"%s/%d\"", first ? "" : ",", text, bits);
			first = 0;
			if (family == AF_INET && def[0] == 0 && (flags & IFF_UP) && !(flags & IFF_LOOPBACK))
				snprintf(def, sizeof def, "%s", a->ifa_name);
		}
		len += snprintf(out + len, cap - len, "]}");
	}
	snprintf(out + len, cap - len, "],\"default_interface\":\"%s\",\"gateway\":\"\"}", def);
	freeifaddrs(list);
	return out;
}

struct waiter {
	noli_mesh_handle h;
	uint64_t after;
	uint64_t seq;
	int32_t rc;
	char *json;
	char err[256];
};

static void *wait_forever(void *arg) {
	struct waiter *w = arg;
	w->rc = noli_mesh_status_wait(w->h, w->after, NOLI_MESH_WAIT_FOREVER, &w->seq, &w->json, w->err, sizeof w->err);
	return NULL;
}

static void sleep_ms(long ms) {
	struct timespec delay = {ms / 1000, (ms % 1000) * 1000000L};
	nanosleep(&delay, NULL);
}

static int live(noli_mesh_handle h, const char *dir) {
	char state[32] = "", url[512] = "", logs[1100];
	struct stat st;
	EXPECT(noli_mesh_enable(h, err, sizeof err), NOLI_MESH_OK);
	for (int i = 0; i < 600 && strcmp(state, "needs_login") != 0; i++) {
		sleep_100ms();
		status_field(h, "state", state, sizeof state);
	}
	CHECK(strcmp(state, "needs_login") == 0, "live: never reached needs_login");
	for (int i = 0; i < 100 && url[0] == 0; i++) {
		status_field(h, "auth_url", url, sizeof url);
		if (url[0] == 0) sleep_100ms();
	}
	CHECK(strncmp(url, "https://login.tailscale.com/", 28) == 0, "live: no Tailscale auth URL");
	printf("live: state=%s auth_url=%.40s...\n", state, url);
	snprintf(logs, sizeof logs, "%s/tailscale/logs", dir);
	CHECK(stat(logs, &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 077) == 0, "live: no private Tailscale log-state directory");
	/* A network change reaches the running node (netmon kick). */
#if defined(__ANDROID__)
	char *now = device_network();
	EXPECT(noli_mesh_set_network(h, now, err, sizeof err), NOLI_MESH_OK);
	free(now);
#else
	EXPECT(noli_mesh_set_network(h, "{}", err, sizeof err), NOLI_MESH_OK);
#endif
	/* Backgrounding during browser sign-in keeps the pending sign-in. */
	EXPECT(noli_mesh_suspend(h, 5000, err, sizeof err), NOLI_MESH_OK);
	char kept[512] = "";
	status_field(h, "auth_url", kept, sizeof kept);
	status_field(h, "state", state, sizeof state);
	CHECK(strcmp(state, "needs_login") == 0 && strcmp(kept, url) == 0, "live: suspend discarded the pending sign-in");
	EXPECT(noli_mesh_resume(h, err, sizeof err), NOLI_MESH_OK);
	EXPECT(noli_mesh_login(h, err, sizeof err), NOLI_MESH_OK);
	EXPECT(noli_mesh_disconnect(h, err, sizeof err), NOLI_MESH_OK);
	status_field(h, "state", state, sizeof state);
	CHECK(strcmp(state, "disabled") == 0, "live: disconnect did not stop the node");
	return 0;
}

/* Concurrent callers racing noli_mesh_close: every result must be a defined
 * outcome, and each worker must eventually see the handle closed. */
struct worker {
	noli_mesh_handle handle;
	int calls;
	int unexpected;
};

static void *call_until_closed(void *arg) {
	struct worker *w = arg;
	char message[128];
	for (;;) {
		char *json = NULL;
		int32_t codes[3];
		codes[0] = noli_mesh_status(w->handle, &json, message, sizeof message);
		noli_mesh_string_free(json);
		codes[1] = noli_mesh_wait_ready(w->handle, unknown_id, 0, message, sizeof message);
		codes[2] = noli_mesh_forget(w->handle, unknown_id, message, sizeof message);
		w->calls += 3;
		if (codes[0] != NOLI_MESH_OK && codes[0] != NOLI_MESH_E_HANDLE) w->unexpected++;
		if (codes[1] != NOLI_MESH_E_NOT_PAIRED && codes[1] != NOLI_MESH_E_HANDLE) w->unexpected++;
		if (codes[2] != NOLI_MESH_E_NOT_PAIRED && codes[2] != NOLI_MESH_E_HANDLE) w->unexpected++;
		if (codes[0] == NOLI_MESH_E_HANDLE) return NULL;
	}
}

static void concurrent_close(const char *dir, const char *other) {
	noli_mesh_handle h = 0, next = 0;
	EXPECT(noli_mesh_open(dir, "Phone", &protector, &h, err, sizeof err), NOLI_MESH_OK);
	struct worker workers[6];
	pthread_t threads[6];
	for (int i = 0; i < 6; i++) {
		workers[i] = (struct worker){h, 0, 0};
		CHECK(pthread_create(&threads[i], NULL, call_until_closed, &workers[i]) == 0, "pthread_create");
	}
	sleep_100ms();
	EXPECT(noli_mesh_close(h, err, sizeof err), NOLI_MESH_OK);
	/* close returned: the slot is free for another directory at once. */
	EXPECT(noli_mesh_open(other, "Phone", &other_protector, &next, err, sizeof err), NOLI_MESH_OK);
	int calls = 0;
	for (int i = 0; i < 6; i++) {
		pthread_join(threads[i], NULL);
		calls += workers[i].calls;
		CHECK(workers[i].unexpected == 0, "a call racing close returned an undefined code");
	}
	CHECK(calls > 6, "workers made no calls before close");
	EXPECT(noli_mesh_close(next, err, sizeof err), NOLI_MESH_OK);
	printf("concurrent: %d calls racing close\n", calls);
}

int main(int argc, char **argv) {
	if (argc < 2) {
		fprintf(stderr, "usage: %s <scratch dir> [--live]\n", argv[0]);
		return 2;
	}
	char dir[1024], other[1024], unsafe_dir[1024];
	snprintf(dir, sizeof dir, "%s/state", argv[1]);
	snprintf(other, sizeof other, "%s/other", argv[1]);
	snprintf(unsafe_dir, sizeof unsafe_dir, "%s/unsafe", argv[1]);

	CHECK(noli_mesh_abi_version() == NOLI_MESH_ABI_VERSION, "ABI version mismatch");
	noli_mesh_string_free(NULL);

	/* open: argument validation and unsafe directories. */
	noli_mesh_handle h = 99;
	EXPECT(noli_mesh_open(NULL, "Phone", &protector, &h, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	CHECK(h == 0 && err[0] != 0, "failed open left a handle or no message");
	EXPECT(noli_mesh_open("relative/state", "Phone", &protector, &h, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_open(dir, NULL, &protector, &h, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_open(dir, "Phone", &protector, NULL, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_open(dir, "Phone", NULL, &h, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	noli_mesh_key_protector partial = protector;
	partial.prune = NULL;
	EXPECT(noli_mesh_open(dir, "Phone", &partial, &h, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	CHECK(h == 0 && keystore.calls == 0, "invalid protector opened or reached the keystore");
	/* A locked keystore cannot create state: nothing is written. */
	keystore.locked = 1;
	EXPECT(noli_mesh_open(dir, "Phone", &protector, &h, err, sizeof err), NOLI_MESH_E_KEY_LOCKED);
	keystore.locked = 0;
	CHECK(h == 0 && key_count(&keystore) == 0, "locked keystore opened a node or created a key");
	CHECK(mkdir(unsafe_dir, 0755) == 0 && chmod(unsafe_dir, 0755) == 0, "cannot create world-readable dir");
	EXPECT(noli_mesh_open(unsafe_dir, "Phone", &protector, &h, err, sizeof err), NOLI_MESH_E_STORAGE);
	CHECK(h == 0, "unsafe directory opened");

	EXPECT(noli_mesh_open(dir, "Phone", &protector, &h, err, sizeof err), NOLI_MESH_OK);
	CHECK(h != 0 && err[0] == 0, "open returned handle 0 or a message on success");
	struct stat st;
	CHECK(stat(dir, &st) == 0 && (st.st_mode & 0777) == 0700, "state directory is not private");
	char sealed[1100], plain[1100];
	snprintf(sealed, sizeof sealed, "%s/state.sealed", dir);
	snprintf(plain, sizeof plain, "%s/state.json", dir);
	CHECK(stat(sealed, &st) == 0 && (st.st_mode & 0777) == 0600, "no private sealed state");
	CHECK(stat(plain, &st) != 0 && errno == ENOENT, "plaintext state written");
	CHECK(key_count(&keystore) == 1, "open did not create exactly one platform key");

	/* One node per process, whatever the directory. */
	noli_mesh_handle second = 99;
	EXPECT(noli_mesh_open(other, "Phone", &other_protector, &second, err, sizeof err), NOLI_MESH_E_BUSY);
	EXPECT(noli_mesh_open(dir, "Phone", &protector, &second, err, sizeof err), NOLI_MESH_E_BUSY);
	CHECK(second == 0, "busy open returned a handle");

	/* status JSON ownership and content. */
	char *json = (char *)1;
	EXPECT(noli_mesh_status(h, NULL, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_status(h + 1000, &json, err, sizeof err), NOLI_MESH_E_HANDLE);
	CHECK(json == NULL, "failed status left a JSON pointer");
	EXPECT(noli_mesh_status(h, &json, err, sizeof err), NOLI_MESH_OK);
	CHECK(!contains(json, "state_reset"), "fresh install reported a state reset");
	CHECK(contains(json, "\"state\":\"disabled\"") && contains(json, "\"controllers\":[]") &&
	          contains(json, "\"context_api\":0") && contains(json, "\"name\":\"Phone\"") &&
	          contains(json, "\"enabled\":false"),
	      "unexpected initial status");
	char identity[80];
	json_string(json, "instance_id", identity, sizeof identity);
	CHECK(strlen(identity) == 64, "no instance id");
	noli_mesh_string_free(json);

	/* Error buffer: truncation, tiny and absent buffers. */
	char small[4] = {'x', 'x', 'x', 'x'};
	EXPECT(noli_mesh_status(0, &json, small, sizeof small), NOLI_MESH_E_HANDLE);
	CHECK(strlen(small) == 3, "message not truncated to buffer");
	char one[1] = {'x'};
	EXPECT(noli_mesh_status(0, &json, one, sizeof one), NOLI_MESH_E_HANDLE);
	CHECK(one[0] == 0, "one-byte buffer not terminated");
	EXPECT(noli_mesh_status(0, &json, NULL, 0), NOLI_MESH_E_HANDLE);

	/* Offline node: every network operation is refused with a state error. */
	EXPECT(noli_mesh_login(h, err, sizeof err), NOLI_MESH_E_STATE);
	EXPECT(noli_mesh_discover(h, err, sizeof err), NOLI_MESH_E_STATE);
	json = (char *)1;
	EXPECT(noli_mesh_pair_start(h, NULL, &json, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_pair_start(h, "", &json, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_pair_start(h, "nPeer", NULL, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_pair_start(h, "nPeer", &json, err, sizeof err), NOLI_MESH_E_STATE);
	CHECK(json == NULL, "failed pair_start left a JSON pointer");
	EXPECT(noli_mesh_pair_confirm(h, NULL, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_pair_confirm(h, "short", err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_pair_confirm(h, upper_id, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_pair_confirm(h, unknown_id, err, sizeof err), NOLI_MESH_E_STATE);
	EXPECT(noli_mesh_pair_cancel(h, unknown_id, err, sizeof err), NOLI_MESH_E_STATE);
	EXPECT(noli_mesh_forget(h, NULL, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_forget(h, unknown_id, err, sizeof err), NOLI_MESH_E_NOT_PAIRED);
	EXPECT(noli_mesh_wait_ready(h, unknown_id, 60001, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_wait_ready(h, unknown_id, 0, err, sizeof err), NOLI_MESH_E_NOT_PAIRED);
	int32_t fd = 7;
	EXPECT(noli_mesh_dial(h, unknown_id, NULL, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_dial(h, "../../etc", &fd, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	CHECK(fd == -1, "failed dial left a descriptor");
	fd = 7;
	EXPECT(noli_mesh_dial(h, unknown_id, &fd, err, sizeof err), NOLI_MESH_E_STATE);
	CHECK(fd == -1, "offline dial left a descriptor");
	/* The forwarded dial has the same arguments, codes and descriptor rules. */
	fd = 7;
	EXPECT(noli_mesh_dial_forwarded(h, unknown_id, NULL, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_dial_forwarded(h, NULL, &fd, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	CHECK(fd == -1, "failed forwarded dial left a descriptor");
	fd = 7;
	EXPECT(noli_mesh_dial_forwarded(h, upper_id, &fd, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	CHECK(fd == -1, "failed forwarded dial left a descriptor");
	fd = 7;
	EXPECT(noli_mesh_dial_forwarded(h, unknown_id, &fd, err, sizeof err), NOLI_MESH_E_STATE);
	CHECK(fd == -1 && err[0] != 0, "offline forwarded dial left a descriptor or no message");
	EXPECT(noli_mesh_disconnect(h, err, sizeof err), NOLI_MESH_OK);

	/* Status event stream: argument checks, the current snapshot, and no
	 * event (a timeout) while nothing changes. */
	uint64_t seq = 7;
	json = (char *)1;
	EXPECT(noli_mesh_status_wait(h, 0, 0, NULL, &json, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_status_wait(h, 0, 0, &seq, NULL, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_status_wait(h, 0, 60001, &seq, &json, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	CHECK(json == NULL, "failed status_wait left a JSON pointer");
	EXPECT(noli_mesh_status_wait(h, 0, 0, &seq, &json, err, sizeof err), NOLI_MESH_OK);
	CHECK(seq > 0 && contains(json, "\"state\":\"disabled\"") && contains(json, identity), "status_wait snapshot");
	noli_mesh_string_free(json);
	uint64_t same = 0;
	json = (char *)1;
	EXPECT(noli_mesh_status_wait(h, seq, 50, &same, &json, err, sizeof err), NOLI_MESH_E_UNAVAILABLE);
	CHECK(same == seq && json == NULL, "timed-out status_wait outputs");

	/* Lifecycle on a disabled node: suspend and resume keep it off. */
	EXPECT(noli_mesh_suspend(h, 60001, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_suspend(h, 1000, err, sizeof err), NOLI_MESH_OK);
	EXPECT(noli_mesh_resume(h, err, sizeof err), NOLI_MESH_OK);
	char lifecycle_state[32];
	status_field(h, "state", lifecycle_state, sizeof lifecycle_state);
	CHECK(strcmp(lifecycle_state, "disabled") == 0, "suspend/resume turned a disabled node on");
	EXPECT(noli_mesh_status_wait(h, seq, 0, &same, &json, err, sizeof err), NOLI_MESH_E_UNAVAILABLE);

	/* Network reports are validated against the platform. */
	EXPECT(noli_mesh_set_network(h, NULL, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_set_network(h, "{", err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_set_network(h, "{\"vpn\":true}", err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
#if defined(__ANDROID__)
	/* The app owns the interface list: nothing starts before it is reported. */
	EXPECT(noli_mesh_enable(h, err, sizeof err), NOLI_MESH_E_STATE);
	EXPECT(noli_mesh_set_network(h, "{}", err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_set_network(h, "{\"interfaces\":[],\"default_interface\":\"wlan0\"}", err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_set_network(h, "{\"interfaces\":[],\"gateway\":\"router\"}", err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_set_network(h, "{\"interfaces\":[]}", err, sizeof err), NOLI_MESH_OK);
	char *device = device_network();
	CHECK(device != NULL, "getifaddrs failed");
	printf("android: reporting %s\n", device);
	EXPECT(noli_mesh_set_network(h, device, err, sizeof err), NOLI_MESH_OK);
	free(device);
#elif defined(__APPLE__)
	EXPECT(noli_mesh_set_network(h, "{\"interfaces\":[]}", err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_set_network(h, "{\"default_interface\":\"lo0\",\"gateway\":\"192.168.1.1\"}", err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	/* The sticky Darwin default-route override is never set. */
	EXPECT(noli_mesh_set_network(h, "{\"default_interface\":\"lo0\"}", err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_set_network(h, "{\"default_interface\":\"\"}", err, sizeof err), NOLI_MESH_OK);
	EXPECT(noli_mesh_set_network(h, "{}", err, sizeof err), NOLI_MESH_OK);
#else
	EXPECT(noli_mesh_set_network(h, "{\"default_interface\":\"eth0\"}", err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_set_network(h, "{}", err, sizeof err), NOLI_MESH_OK);
#endif
#if !defined(__ANDROID__)
	/* Platforms that enumerate interfaces themselves refuse even a real list. */
	char *device = device_network();
	CHECK(device != NULL, "getifaddrs failed");
	EXPECT(noli_mesh_set_network(h, device, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	free(device);
#endif

	int was_live = argc > 2 && strcmp(argv[2], "--live") == 0;
	if (was_live) live(h, dir);

	/* reset replaces the application identity and removes the embedded
	 * node's state, including its log-state directory. A waiting status
	 * reader sees the new identity as one event. */
	struct waiter reader = {.h = h};
	char *snapshot = NULL;
	EXPECT(noli_mesh_status_wait(h, 0, 0, &reader.after, &snapshot, err, sizeof err), NOLI_MESH_OK);
	noli_mesh_string_free(snapshot);
	pthread_t reader_thread;
	CHECK(pthread_create(&reader_thread, NULL, wait_forever, &reader) == 0, "cannot start waiter");
	sleep_ms(100);
	EXPECT(noli_mesh_reset(h, err, sizeof err), NOLI_MESH_OK);
	pthread_join(reader_thread, NULL);
	char tailscale[1100];
	snprintf(tailscale, sizeof tailscale, "%s/tailscale", dir);
	CHECK(stat(tailscale, &st) != 0 && errno == ENOENT, "reset kept embedded Tailscale state");
	if (was_live) printf("live: reset removed %s\n", "<state>/tailscale");
	char reset_identity[80], event_identity[80];
	status_field(h, "instance_id", reset_identity, sizeof reset_identity);
	CHECK(strlen(reset_identity) == 64 && strcmp(reset_identity, identity) != 0, "reset kept the identity");
	json_string(reader.json, "instance_id", event_identity, sizeof event_identity);
	CHECK(reader.rc == NOLI_MESH_OK && reader.seq > reader.after && strcmp(event_identity, reset_identity) == 0,
	      "status_wait did not deliver the reset as an event");
	noli_mesh_string_free(reader.json);
	CHECK(key_count(&keystore) == 1, "reset kept the previous platform key");
	/* Reset needs a new key generation; a locked keystore changes nothing. */
	keystore.locked = 1;
	EXPECT(noli_mesh_reset(h, err, sizeof err), NOLI_MESH_E_KEY_LOCKED);
	keystore.locked = 0;
	char unchanged[80];
	status_field(h, "instance_id", unchanged, sizeof unchanged);
	CHECK(strcmp(unchanged, reset_identity) == 0, "failed reset changed the identity");
	/* A keystore failure after the commit point is not "nothing changed". */
	keystore.prune_locked = 1;
	EXPECT(noli_mesh_reset(h, err, sizeof err), NOLI_MESH_E_RESET_INCOMPLETE);
	keystore.prune_locked = 0;
	status_field(h, "instance_id", unchanged, sizeof unchanged);
	CHECK(strlen(unchanged) == 64 && strcmp(unchanged, reset_identity) != 0, "incomplete reset kept the identity");
	EXPECT(noli_mesh_enable(h, err, sizeof err), NOLI_MESH_E_STATE);
	EXPECT(noli_mesh_reset(h, err, sizeof err), NOLI_MESH_OK);
	CHECK(key_count(&keystore) == 1, "retried reset kept an old platform key");
	status_field(h, "instance_id", reset_identity, sizeof reset_identity);
	/* Discard is refused while the node owns the directory. */
	EXPECT(noli_mesh_discard_protected_state(dir, &protector, err, sizeof err), NOLI_MESH_E_BUSY);
	EXPECT(noli_mesh_acknowledge_state_reset(h, err, sizeof err), NOLI_MESH_OK);

	/* close, double close and every export on the closed handle. */
	EXPECT(noli_mesh_close(h, err, sizeof err), NOLI_MESH_OK);
	EXPECT(noli_mesh_close(h, err, sizeof err), NOLI_MESH_E_HANDLE);
	EXPECT(noli_mesh_close(0, err, sizeof err), NOLI_MESH_E_HANDLE);
	EXPECT(noli_mesh_enable(h, err, sizeof err), NOLI_MESH_E_HANDLE);
	EXPECT(noli_mesh_login(h, err, sizeof err), NOLI_MESH_E_HANDLE);
	EXPECT(noli_mesh_disconnect(h, err, sizeof err), NOLI_MESH_E_HANDLE);
	EXPECT(noli_mesh_reset(h, err, sizeof err), NOLI_MESH_E_HANDLE);
	EXPECT(noli_mesh_status(h, &json, err, sizeof err), NOLI_MESH_E_HANDLE);
	EXPECT(noli_mesh_discover(h, err, sizeof err), NOLI_MESH_E_HANDLE);
	EXPECT(noli_mesh_pair_start(h, "nPeer", &json, err, sizeof err), NOLI_MESH_E_HANDLE);
	EXPECT(noli_mesh_pair_confirm(h, unknown_id, err, sizeof err), NOLI_MESH_E_HANDLE);
	EXPECT(noli_mesh_pair_cancel(h, unknown_id, err, sizeof err), NOLI_MESH_E_HANDLE);
	EXPECT(noli_mesh_forget(h, unknown_id, err, sizeof err), NOLI_MESH_E_HANDLE);
	EXPECT(noli_mesh_wait_ready(h, unknown_id, 0, err, sizeof err), NOLI_MESH_E_HANDLE);
	EXPECT(noli_mesh_dial(h, unknown_id, &fd, err, sizeof err), NOLI_MESH_E_HANDLE);
	fd = 7;
	EXPECT(noli_mesh_dial_forwarded(h, unknown_id, &fd, err, sizeof err), NOLI_MESH_E_HANDLE);
	CHECK(fd == -1, "closed-handle forwarded dial left a descriptor");
	EXPECT(noli_mesh_set_network(h, "{}", err, sizeof err), NOLI_MESH_E_HANDLE);
	EXPECT(noli_mesh_suspend(h, 0, err, sizeof err), NOLI_MESH_E_HANDLE);
	EXPECT(noli_mesh_resume(h, err, sizeof err), NOLI_MESH_E_HANDLE);
	uint64_t closed_seq = 5;
	EXPECT(noli_mesh_status_wait(h, 0, 0, &closed_seq, &json, err, sizeof err), NOLI_MESH_E_HANDLE);
	CHECK(closed_seq == 0 && json == NULL, "closed status_wait left outputs");
	EXPECT(noli_mesh_acknowledge_state_reset(h, err, sizeof err), NOLI_MESH_E_HANDLE);

	concurrent_close(dir, other);

	/* Reopen: a new handle, never the old one; identity persisted. */
	noli_mesh_handle again = 0;
	EXPECT(noli_mesh_open(dir, "Phone", &protector, &again, err, sizeof err), NOLI_MESH_OK);
	CHECK(again != 0 && again != h, "handle reused after close");
	EXPECT(noli_mesh_status(h, &json, err, sizeof err), NOLI_MESH_E_HANDLE);
	char reopened[80];
	status_field(again, "instance_id", reopened, sizeof reopened);
	CHECK(strcmp(reopened, reset_identity) == 0, "identity changed across reopen");

	/* Close wakes a status waiter that waits without a deadline. */
	struct waiter closing = {.h = again};
	uint64_t current = 0;
	EXPECT(noli_mesh_status_wait(again, 0, 0, &current, &json, err, sizeof err), NOLI_MESH_OK);
	noli_mesh_string_free(json);
	closing.after = current;
	pthread_t closer;
	CHECK(pthread_create(&closer, NULL, wait_forever, &closing) == 0, "cannot start waiter");
	sleep_ms(100);
	EXPECT(noli_mesh_close(again, err, sizeof err), NOLI_MESH_OK);
	pthread_join(closer, NULL);
	CHECK(closing.rc == NOLI_MESH_E_HANDLE && closing.json == NULL, "close did not end a waiting status_wait with E_HANDLE");

	/* Goroutine count (no handle, never blocks): after open/close cycles it
	 * returns to the level of a closed node, so a leak per cycle shows. */
	sleep_ms(200);
	uint32_t settled = noli_mesh_goroutine_count();
	CHECK(settled > 0, "goroutine count is zero in a running Go runtime");
	for (int cycle = 0; cycle < 5; cycle++) {
		EXPECT(noli_mesh_open(dir, "Phone", &protector, &again, err, sizeof err), NOLI_MESH_OK);
		EXPECT(noli_mesh_close(again, err, sizeof err), NOLI_MESH_OK);
	}
	uint32_t after = noli_mesh_goroutine_count();
	for (int waited = 0; after > settled && waited < 5000; waited += 20) {
		sleep_ms(20);
		after = noli_mesh_goroutine_count();
	}
	CHECK(after <= settled, "goroutines leaked across open/close cycles");
	printf("goroutines: %u settled, %u after 5 open/close cycles\n", settled, after);

	/* Reinstall: the container is gone but the keystore kept its key. */
	CHECK(unlink(sealed) == 0, "cannot remove sealed state");
	EXPECT(noli_mesh_open(dir, "Phone", &protector, &again, err, sizeof err), NOLI_MESH_OK);
	EXPECT(noli_mesh_status(again, &json, err, sizeof err), NOLI_MESH_OK);
	CHECK(contains(json, "\"state_reset\":\"protected_key_without_state\""), "reinstall did not name the reset");
	json_string(json, "instance_id", reopened, sizeof reopened);
	CHECK(strcmp(reopened, reset_identity) != 0, "reinstall reused the identity");
	noli_mesh_string_free(json);
	CHECK(key_count(&keystore) == 1, "reinstall kept the stale platform key");
	EXPECT(noli_mesh_acknowledge_state_reset(again, err, sizeof err), NOLI_MESH_OK);
	EXPECT(noli_mesh_status(again, &json, err, sizeof err), NOLI_MESH_OK);
	CHECK(!contains(json, "state_reset"), "acknowledged reset still reported");
	noli_mesh_string_free(json);
	EXPECT(noli_mesh_close(again, err, sizeof err), NOLI_MESH_OK);

	/* Unreadable state fails closed until explicitly discarded. */
	CHECK(write_file(sealed, "{\"version\":1}") == 0, "cannot corrupt sealed state");
	EXPECT(noli_mesh_open(dir, "Phone", &protector, &again, err, sizeof err), NOLI_MESH_E_STATE_UNREADABLE);
	CHECK(again == 0 && key_count(&keystore) == 1, "unreadable state opened or changed keys");
	EXPECT(noli_mesh_discard_protected_state(NULL, &protector, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_discard_protected_state(dir, NULL, err, sizeof err), NOLI_MESH_E_INVALID_ARGUMENT);
	EXPECT(noli_mesh_discard_protected_state(dir, &protector, err, sizeof err), NOLI_MESH_OK);
	CHECK(key_count(&keystore) == 0 && stat(sealed, &st) != 0, "discard kept keys or state");
	EXPECT(noli_mesh_open(dir, "Phone", &protector, &again, err, sizeof err), NOLI_MESH_OK);
	status_field(again, "instance_id", reopened, sizeof reopened);
	CHECK(strlen(reopened) == 64 && strcmp(reopened, reset_identity) != 0, "discard did not lead to a new identity");
	EXPECT(noli_mesh_close(again, err, sizeof err), NOLI_MESH_OK);

	if (failures != 0) {
		fprintf(stderr, "%d ABI check(s) failed\n", failures);
		return 1;
	}
	printf("ok: all noli_mesh exports exercised\n");
	return 0;
}
