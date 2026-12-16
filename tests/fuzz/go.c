#define _POSIX_C_SOURCE 200809L
#include "go.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#define GO_FRAME_MAX 16384u
#define GO_TIMEOUT_MS 10000

enum go_state { GO_NEW, GO_DISABLED, GO_RUNNING, GO_CLOSED };
static enum go_state state = GO_NEW;
static pid_t child = -1;
static int input_fd = -1, output_fd = -1;

/* Close stdin to permit normal EOF shutdown, then bound the grace period.
 * SIGKILL followed by waitpid ensures that even a wedged child is reaped. */
static int stop_child(void) {
    int status = 0, attempt;
    pid_t result;
    if (input_fd >= 0) { close(input_fd); input_fd = -1; }
    if (output_fd >= 0) { close(output_fd); output_fd = -1; }
    if (child < 0) return 1;
    for (attempt = 0; attempt < 100; ++attempt) {
        result = waitpid(child, &status, WNOHANG);
        if (result == child) {
            child = -1;
            return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        }
        if (result < 0 && errno != EINTR) {
            child = -1;
            return 0;
        }
        (void)poll(NULL, 0, 10);
    }
    (void)kill(child, SIGKILL);
    do { result = waitpid(child, &status, 0); } while (result < 0 && errno == EINTR);
    child = -1;
    return 0;
}

static void fail(const char *reason) {
    fprintf(stderr, "p521 fuzz Go oracle infrastructure: %s\n", reason);
    state = GO_CLOSED;
    (void)stop_child();
    exit(2);
}

static void fail_errno(const char *operation) {
    char message[256];
    int error = errno;
    (void)snprintf(message, sizeof(message), "%s: %s", operation, strerror(error));
    fail(message);
}

static int64_t now_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) fail_errno("clock_gettime");
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* Keep SIGPIPE handling local to the calling thread without replacing the
 * harness's signal disposition or affecting libFuzzer's background threads. */
static ssize_t pipe_write(const void *data, size_t length) {
    sigset_t blocked, previous, pending;
    struct timespec immediate = {0, 0};
    ssize_t result;
    int error, was_pending, mask_error;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGPIPE);
    mask_error = pthread_sigmask(SIG_BLOCK, &blocked, &previous);
    if (mask_error != 0) { errno = mask_error; fail_errno("blocking SIGPIPE"); }
    if (sigpending(&pending) != 0) fail_errno("reading pending SIGPIPE");
    was_pending = sigismember(&pending, SIGPIPE);
    result = write(input_fd, data, length);
    error = errno;
    if (result < 0 && error == EPIPE && !was_pending) {
        int waited;
        do { waited = sigtimedwait(&blocked, NULL, &immediate); }
        while (waited < 0 && errno == EINTR);
        if (waited < 0 && errno != EAGAIN) fail_errno("consuming SIGPIPE");
    }
    mask_error = pthread_sigmask(SIG_SETMASK, &previous, NULL);
    if (mask_error != 0) { errno = mask_error; fail_errno("restoring signal mask"); }
    errno = error;
    return result;
}

static void transfer(unsigned char *data, size_t length, int writing, int64_t deadline) {
    struct pollfd descriptor;
    descriptor.fd = writing ? input_fd : output_fd;
    descriptor.events = writing ? POLLOUT : POLLIN;
    while (length != 0) {
        int ready;
        int64_t remaining = deadline - now_ms();
        ssize_t moved;
        if (remaining <= 0) fail("request/response deadline exceeded");
        descriptor.revents = 0;
        ready = poll(&descriptor, 1, (int)remaining);
        if (ready < 0) {
            if (errno == EINTR) continue;
            fail_errno("poll");
        }
        if (ready == 0) fail("request/response deadline exceeded");
        if (descriptor.revents & POLLNVAL) fail("invalid IPC descriptor");
        /* A final readable response may accompany POLLHUP. Read it first;
         * an empty pipe reports EOF instead of spinning on HUP/ERR. */
        moved = writing ? pipe_write(data, length) : read(output_fd, data, length);
        if (moved < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            fail_errno(writing ? "writing request" : "reading response");
        }
        if (moved == 0) fail(writing ? "zero-length IPC write" : "unexpected child EOF");
        data += (size_t)moved;
        length -= (size_t)moved;
    }
}

static void put_u32(unsigned char out[4], uint32_t value) {
    out[0] = (unsigned char)(value >> 24);
    out[1] = (unsigned char)(value >> 16);
    out[2] = (unsigned char)(value >> 8);
    out[3] = (unsigned char)value;
}

static uint32_t get_u32(const unsigned char in[4]) {
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

typedef struct {
    unsigned char bytes[GO_FRAME_MAX + 4];
    size_t used;
} request;

static void begin(request *req, unsigned char opcode) {
    req->used = 5;
    req->bytes[4] = opcode;
}

static unsigned char *field_space(request *req, size_t length) {
    unsigned char *data;
    size_t available = sizeof(req->bytes) - req->used;
    if (available < 4 || length > available - 4) fail("request exceeds frame bound");
    put_u32(req->bytes + req->used, (uint32_t)length);
    data = req->bytes + req->used + 4;
    req->used += 4 + length;
    return data;
}

static void field(request *req, const void *data, size_t length) {
    unsigned char *destination = field_space(req, length);
    if (length != 0) {
        if (data == NULL) fail("missing nonempty request field");
        memcpy(destination, data, length);
    }
}

static int exchange(request *req, unsigned char *out, size_t expected) {
    unsigned char header[4], status;
    uint32_t length;
    int64_t deadline;
    if (expected > GO_FRAME_MAX - 1 || (expected != 0 && out == NULL))
        fail("invalid expected response size or output buffer");
    put_u32(req->bytes, (uint32_t)(req->used - 4));
    deadline = now_ms() + GO_TIMEOUT_MS;
    transfer(req->bytes, req->used, 1, deadline);
    transfer(header, sizeof(header), 0, deadline);
    length = get_u32(header);
    if (length == 0 || length > GO_FRAME_MAX) fail("invalid response frame length");
    transfer(&status, 1, 0, deadline);
    if (status > 1) fail("invalid response status");
    if (length != (status ? expected + 1 : 1)) fail("unexpected response payload length");
    if (status) transfer(out, expected, 0, deadline);
    return status;
}

/* All pipe descriptors must be > stderr before spawn's dup2 actions, including
 * when the caller started with one of its standard descriptors closed. */
static int make_pipe(int descriptors[2]) {
    int i;
    if (pipe(descriptors) != 0) return -1;
    for (i = 0; i < 2; ++i) {
        int replacement = fcntl(descriptors[i], F_DUPFD_CLOEXEC, 3);
        if (replacement < 0) {
            int error = errno;
            close(descriptors[0]);
            close(descriptors[1]);
            descriptors[0] = descriptors[1] = -1;
            errno = error;
            return -1;
        }
        close(descriptors[i]);
        descriptors[i] = replacement;
    }
    return 0;
}

void fz_go_init(void) {
    const char *path;
    int to_child[2] = {-1, -1}, from_child[2] = {-1, -1};
    int error = 0, actions_live = 0, flags;
    posix_spawn_file_actions_t actions;
    char *arguments[2];
    request probe;
    unsigned char zero[4] = {0, 0, 0, 0};
    if (state == GO_DISABLED || state == GO_RUNNING) return;
    if (state == GO_CLOSED) fail("oracle used after cleanup");
    path = getenv("P521_FUZZ_GO");
    if (path == NULL) { state = GO_DISABLED; return; }
    if (*path == '\0') fail("P521_FUZZ_GO is configured but empty");
    if (make_pipe(to_child) != 0 || make_pipe(from_child) != 0) {
        error = errno;
        goto spawn_failure;
    }
    error = posix_spawn_file_actions_init(&actions);
    if (error != 0) goto spawn_failure;
    actions_live = 1;
    error = posix_spawn_file_actions_adddup2(&actions, to_child[0], STDIN_FILENO);
    if (error != 0) goto spawn_failure;
    error = posix_spawn_file_actions_adddup2(&actions, from_child[1], STDOUT_FILENO);
    if (error != 0) goto spawn_failure;
    error = posix_spawn_file_actions_addclose(&actions, to_child[0]);
    if (error != 0) goto spawn_failure;
    error = posix_spawn_file_actions_addclose(&actions, to_child[1]);
    if (error != 0) goto spawn_failure;
    error = posix_spawn_file_actions_addclose(&actions, from_child[0]);
    if (error != 0) goto spawn_failure;
    error = posix_spawn_file_actions_addclose(&actions, from_child[1]);
    if (error != 0) goto spawn_failure;
    arguments[0] = (char *)path;
    arguments[1] = NULL;
    /* An executable path, not PATH lookup, a shell command, or a build step. */
    error = posix_spawn(&child, path, &actions, NULL, arguments, environ);
    if (error != 0) { child = -1; goto spawn_failure; }
    posix_spawn_file_actions_destroy(&actions);
    close(to_child[0]);
    close(from_child[1]);
    input_fd = to_child[1];
    output_fd = from_child[0];
    flags = fcntl(input_fd, F_GETFL);
    if (flags < 0 || fcntl(input_fd, F_SETFL, flags | O_NONBLOCK) < 0)
        fail_errno("setting request pipe nonblocking");
    flags = fcntl(output_fd, F_GETFL);
    if (flags < 0 || fcntl(output_fd, F_SETFL, flags | O_NONBLOCK) < 0)
        fail_errno("setting response pipe nonblocking");
    state = GO_RUNNING;
    /* Force configured startup failures to surface during initialization. */
    begin(&probe, 0);
    field(&probe, zero, sizeof(zero));
    field(&probe, "", 0);
    if (exchange(&probe, NULL, 0) != 1) fail("startup expansion was rejected");
    return;

spawn_failure:
    if (actions_live) posix_spawn_file_actions_destroy(&actions);
    if (to_child[0] >= 0) close(to_child[0]);
    if (to_child[1] >= 0) close(to_child[1]);
    if (from_child[0] >= 0) close(from_child[0]);
    if (from_child[1] >= 0) close(from_child[1]);
    errno = error;
    fail_errno("starting configured P521_FUZZ_GO executable");
}

void fz_go_cleanup(void) {
    int ok;
    if (state == GO_CLOSED) return;
    state = GO_CLOSED;
    ok = stop_child();
    if (!ok) fail("child failed or did not exit cleanly during cleanup");
}

int fz_go_expand(unsigned char *out, size_t outlen, const char *tag,
                 const p521_hash_part *parts, size_t count) {
    request req;
    unsigned char length[4];
    size_t i;
    fz_go_init();
    if (state == GO_DISABLED) return -1;
    if (outlen > GO_FRAME_MAX - 1 || tag == NULL || (count != 0 && parts == NULL))
        fail("invalid expansion request");
    put_u32(length, (uint32_t)outlen);
    begin(&req, 0);
    field(&req, length, sizeof(length));
    field(&req, tag, strlen(tag));
    for (i = 0; i < count; ++i) field(&req, parts[i].data, parts[i].len);
    return exchange(&req, out, outlen);
}

int fz_go_schnorr_sign(unsigned char out132[132], const unsigned char secret66[66],
                      const unsigned char *msg, size_t len,
                      const unsigned char aux32[32]) {
    request req;
    static const unsigned char zero[32] = {0};
    fz_go_init();
    if (state == GO_DISABLED) return -1;
    begin(&req, 1);
    field(&req, secret66, 66);
    field(&req, msg, len);
    field(&req, aux32 != NULL ? aux32 : zero, 32);
    return exchange(&req, out132, 132);
}

int fz_go_schnorr_verify(const unsigned char public66[66], const unsigned char *msg,
                        size_t len, const unsigned char sig132[132]) {
    request req;
    fz_go_init();
    if (state == GO_DISABLED) return -1;
    begin(&req, 2);
    field(&req, public66, 66);
    field(&req, msg, len);
    field(&req, sig132, 132);
    return exchange(&req, NULL, 0);
}

int fz_go_hd(unsigned char out197[197], const unsigned char *seed, size_t seedlen,
             const uint32_t *path, size_t count, unsigned char neuter_at) {
    request req;
    unsigned char *encoded;
    size_t i;
    int result;
    fz_go_init();
    if (state == GO_DISABLED) return -1;
    if (count > GO_FRAME_MAX / 4 || (count != 0 && path == NULL) ||
        (neuter_at != 255 && neuter_at > count)) fail("invalid HD path request");
    begin(&req, 3);
    field(&req, seed, seedlen);
    encoded = field_space(&req, count * 4);
    for (i = 0; i < count; ++i) put_u32(encoded + i * 4, path[i]);
    field(&req, &neuter_at, 1);
    result = exchange(&req, out197, 197);
    if (result) {
        if (out197[0] > 1) fail("invalid HD response kind");
        if (out197[0] == 1) {
            for (i = 1; i <= 66; ++i)
                if (out197[i] != 0) fail("public HD response contains secret data");
        }
    }
    return result;
}
