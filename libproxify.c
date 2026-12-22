/*
 * libproxify: LD_PRELOAD shim that sends a program's TCP connections
 * through a SOCKS5 proxy, proxychains-style.
 *
 *   cc -O2 -Wall -shared -fPIC -o libproxify.so libproxify.c -ldl -pthread
 *   PROXIFY_SOCKS=127.0.0.1:1080 LD_PRELOAD=$PWD/libproxify.so curl https://example.com
 *
 * Hooks:
 *   connect()      TCP connects to non-loopback addresses go to the proxy,
 *                  followed by a SOCKS5 CONNECT for the real destination.
 *   getaddrinfo()  dotted hostnames get a fake address from 198.18.0.0/15;
 *                  connect() swaps the name back in, so the proxy does the DNS.
 *
 * Environment:
 *   PROXIFY_SOCKS=host:port   numeric proxy address, e.g. 127.0.0.1:1080 or [::1]:1080
 *   PROXIFY_LOOPBACK=1        also proxy connections to loopback addresses
 *   PROXIFY_VERBOSE=1         log each redirected connection to stderr
 *   PROXIFY_FAKE_DNS=0        resolve names locally; the proxy then only sees IPs
 *   PROXIFY_TIMEOUT_MS=15000  limit for each step of the SOCKS handshake
 *
 * Does not affect statically linked programs (most Go binaries), setuid
 * programs, UDP, or software that does its own DNS (the proxy then sees IPs).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

typedef int (*connect_fn)(int, const struct sockaddr *, socklen_t);
typedef int (*getaddrinfo_fn)(const char *, const char *, const struct addrinfo *,
                              struct addrinfo **);

static connect_fn real_connect;
static getaddrinfo_fn real_getaddrinfo;

static int enabled;
static int proxy_family;               /* AF_INET or AF_INET6 */
static struct in_addr proxy_v4;
static struct in6_addr proxy_v6;
static uint16_t proxy_port;            /* network byte order */
static int opt_loopback, opt_verbose, opt_fake_dns = 1, opt_timeout_ms = 15000;

/* ------------------------------------------------------------------ setup */

__attribute__((format(printf, 1, 2)))
static void plog(const char *fmt, ...) {
    if (!opt_verbose) return;
    char line[512];
    int n = snprintf(line, sizeof line, "[libproxify %d] ", (int)getpid());
    va_list ap;
    va_start(ap, fmt);
    n += vsnprintf(line + n, sizeof line - n, fmt, ap);
    va_end(ap);
    if (n > (int)sizeof line - 2) n = (int)sizeof line - 2;
    line[n++] = '\n';
    ssize_t ignored = write(STDERR_FILENO, line, n);  /* no stdio: async-safe, no locks */
    (void)ignored;
}

static void init(void) {
    real_connect = (connect_fn)dlsym(RTLD_NEXT, "connect");
    real_getaddrinfo = (getaddrinfo_fn)dlsym(RTLD_NEXT, "getaddrinfo");

    const char *v;
    opt_loopback = (v = getenv("PROXIFY_LOOPBACK")) && strcmp(v, "1") == 0;
    opt_verbose = (v = getenv("PROXIFY_VERBOSE")) && strcmp(v, "1") == 0;
    opt_fake_dns = !((v = getenv("PROXIFY_FAKE_DNS")) && strcmp(v, "0") == 0);
    if ((v = getenv("PROXIFY_TIMEOUT_MS")) && atoi(v) > 0) opt_timeout_ms = atoi(v);

    const char *spec = getenv("PROXIFY_SOCKS");
    if (!spec || !*spec || !real_connect || !real_getaddrinfo) return;

    char host[INET6_ADDRSTRLEN + 2] = {0};
    const char *colon = strrchr(spec, ':');
    if (!colon || colon == spec || (size_t)(colon - spec) >= sizeof host) goto bad;
    memcpy(host, spec, colon - spec);
    if (host[0] == '[') {                       /* [v6]:port */
        size_t len = strlen(host);
        if (host[len - 1] != ']') goto bad;
        host[len - 1] = '\0';
        memmove(host, host + 1, len - 1);
    }
    long port = strtol(colon + 1, NULL, 10);
    if (port <= 0 || port > 65535) goto bad;
    proxy_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &proxy_v4) == 1) proxy_family = AF_INET;
    else if (inet_pton(AF_INET6, host, &proxy_v6) == 1) proxy_family = AF_INET6;
    else goto bad;
    enabled = 1;
    plog("proxying TCP via socks5 %s:%u", host, (unsigned)port);
    return;
bad:
    fprintf(stderr, "[libproxify] PROXIFY_SOCKS=%s is not a numeric host:port; disabled\n", spec);
}

static pthread_once_t init_once = PTHREAD_ONCE_INIT;
static void ensure_init(void) { pthread_once(&init_once, init); }
__attribute__((constructor)) static void libproxify_ctor(void) { ensure_init(); }

/* --------------------------------------------------------------- fake DNS */

#define FAKE_BASE 0xC6120000u              /* 198.18.0.0 */
#define FAKE_MAX  131070u                  /* usable hosts in a /15 */

static char **fake_names;                  /* fake_names[i] owns 198.18.0.0 + i + 1 */
static unsigned fake_count, fake_cap;
static pthread_mutex_t fake_lock = PTHREAD_MUTEX_INITIALIZER;

/* Returns the fake IPv4 (host byte order) for name, or 0 if the table is full. */
static uint32_t fake_ip_for(const char *name) {
    char norm[256];
    size_t len = strlen(name);
    if (len == 0 || len >= sizeof norm) return 0;
    for (size_t i = 0; i < len; i++) norm[i] = (char)tolower((unsigned char)name[i]);
    if (norm[len - 1] == '.') len--;
    norm[len] = '\0';

    uint32_t ip = 0;
    pthread_mutex_lock(&fake_lock);
    for (unsigned i = 0; i < fake_count; i++)
        if (strcmp(fake_names[i], norm) == 0) { ip = FAKE_BASE + i + 1; goto done; }
    if (fake_count >= FAKE_MAX) goto done;
    if (fake_count == fake_cap) {
        unsigned cap = fake_cap ? fake_cap * 2 : 64;
        char **grown = realloc(fake_names, cap * sizeof *grown);
        if (!grown) goto done;
        fake_names = grown;
        fake_cap = cap;
    }
    if (!(fake_names[fake_count] = strdup(norm))) goto done;
    ip = FAKE_BASE + ++fake_count;
done:
    pthread_mutex_unlock(&fake_lock);
    return ip;
}

/* Copies the name behind a fake address into out; returns 0 if it isn't one. */
static int fake_name_of(struct in_addr a, char *out, size_t outlen) {
    uint32_t ip = ntohl(a.s_addr);
    if (ip <= FAKE_BASE || ip > FAKE_BASE + FAKE_MAX) return 0;
    int found = 0;
    pthread_mutex_lock(&fake_lock);
    unsigned idx = ip - FAKE_BASE - 1;
    if (idx < fake_count) {
        snprintf(out, outlen, "%s", fake_names[idx]);
        found = 1;
    }
    pthread_mutex_unlock(&fake_lock);
    return found;
}

static int should_fake(const char *node, const struct addrinfo *hints) {
    struct in6_addr tmp;
    if (!opt_fake_dns || !node || !*node) return 0;
    if (inet_pton(AF_INET, node, &tmp) == 1 || inet_pton(AF_INET6, node, &tmp) == 1) return 0;
    if (!strchr(node, '.')) return 0;                    /* "localhost", the machine's own name */
    size_t len = strlen(node);
    if (len >= 10 && strcasecmp(node + len - 10, ".localhost") == 0) return 0;
    if (len >= 11 && strcasecmp(node + len - 11, ".localhost.") == 0) return 0;
    if (hints) {
        if (hints->ai_flags & AI_NUMERICHOST) return 0;
        if (hints->ai_family != AF_UNSPEC && hints->ai_family != AF_INET) return 0;
        if (hints->ai_socktype != 0 && hints->ai_socktype != SOCK_STREAM) return 0;
    }
    return 1;
}

int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints,
                struct addrinfo **res) {
    ensure_init();
    if (!real_getaddrinfo) return EAI_SYSTEM;
    if (!enabled || !should_fake(node, hints)) return real_getaddrinfo(node, service, hints, res);

    uint32_t ip = fake_ip_for(node);
    if (!ip) return real_getaddrinfo(node, service, hints, res);

    char text[INET_ADDRSTRLEN];
    struct in_addr a = { .s_addr = htonl(ip) };
    inet_ntop(AF_INET, &a, text, sizeof text);

    /* Let libc build the result from the numeric fake address, so the
       application's freeaddrinfo() works unchanged. */
    struct addrinfo h = {0};
    if (hints) {
        h.ai_flags = hints->ai_flags;
        h.ai_socktype = hints->ai_socktype;
        h.ai_protocol = hints->ai_protocol;
    }
    h.ai_family = AF_INET;
    h.ai_flags = (h.ai_flags | AI_NUMERICHOST) & ~AI_ADDRCONFIG;
    if (h.ai_socktype == 0) h.ai_socktype = SOCK_STREAM;
    return real_getaddrinfo(text, service, &h, res);
}

/* ---------------------------------------------------------------- connect */

static int wait_fd(int fd, short events) {
    struct pollfd p = { .fd = fd, .events = events };
    for (;;) {
        int r = poll(&p, 1, opt_timeout_ms);
        if (r > 0) return 0;
        if (r == 0) { errno = ETIMEDOUT; return -1; }
        if (errno != EINTR) return -1;
    }
}

static int send_all(int fd, const unsigned char *buf, size_t n) {
    while (n) {
        if (wait_fd(fd, POLLOUT) < 0) return -1;
        ssize_t w = send(fd, buf, n, MSG_NOSIGNAL);
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        buf += w;
        n -= (size_t)w;
    }
    return 0;
}

static int recv_all(int fd, unsigned char *buf, size_t n) {
    while (n) {
        if (wait_fd(fd, POLLIN) < 0) return -1;
        ssize_t r = recv(fd, buf, n, 0);
        if (r == 0) { errno = ECONNRESET; return -1; }
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        buf += r;
        n -= (size_t)r;
    }
    return 0;
}

static int reply_errno(unsigned char code) {
    switch (code) {
    case 2: return EACCES;         /* not allowed by ruleset */
    case 3: return ENETUNREACH;
    case 4: return EHOSTUNREACH;
    case 6: return ETIMEDOUT;      /* TTL expired */
    default: return ECONNREFUSED;  /* general failure, refused, unsupported */
    }
}

static int socks5_handshake(int fd, const char *host, uint16_t port_be) {
    unsigned char buf[262 + 6];
    if (send_all(fd, (const unsigned char *)"\x05\x01\x00", 3) < 0) return -1;
    if (recv_all(fd, buf, 2) < 0) return -1;
    if (buf[0] != 5 || buf[1] != 0) { errno = ECONNREFUSED; return -1; }

    size_t n = 0;
    buf[n++] = 5; buf[n++] = 1; buf[n++] = 0;          /* VER, CMD=CONNECT, RSV */
    struct in6_addr a6;
    struct in_addr a4;
    if (inet_pton(AF_INET, host, &a4) == 1) {
        buf[n++] = 1; memcpy(buf + n, &a4, 4); n += 4;
    } else if (inet_pton(AF_INET6, host, &a6) == 1) {
        buf[n++] = 4; memcpy(buf + n, &a6, 16); n += 16;
    } else {
        size_t len = strlen(host);
        if (len > 255) { errno = ENAMETOOLONG; return -1; }
        buf[n++] = 3; buf[n++] = (unsigned char)len; memcpy(buf + n, host, len); n += len;
    }
    memcpy(buf + n, &port_be, 2); n += 2;
    if (send_all(fd, buf, n) < 0) return -1;

    if (recv_all(fd, buf, 4) < 0) return -1;
    if (buf[0] != 5) { errno = ECONNREFUSED; return -1; }
    if (buf[1] != 0) { errno = reply_errno(buf[1]); return -1; }
    size_t rest;
    switch (buf[3]) {
    case 1: rest = 4 + 2; break;
    case 4: rest = 16 + 2; break;
    case 3:
        if (recv_all(fd, buf, 1) < 0) return -1;
        rest = (size_t)buf[0] + 2;
        break;
    default: errno = ECONNREFUSED; return -1;
    }
    return recv_all(fd, buf, rest);
}

/* Decide whether a destination should be proxied; fill host/port if so. */
static int proxy_target(const struct sockaddr *addr, socklen_t len,
                        char *host, size_t hostlen, uint16_t *port_be) {
    struct in_addr v4;
    if (addr->sa_family == AF_INET) {
        if (len < (socklen_t)sizeof(struct sockaddr_in)) return 0;
        const struct sockaddr_in *s = (const struct sockaddr_in *)addr;
        v4 = s->sin_addr;
        *port_be = s->sin_port;
    } else if (addr->sa_family == AF_INET6) {
        if (len < (socklen_t)sizeof(struct sockaddr_in6)) return 0;
        const struct sockaddr_in6 *s = (const struct sockaddr_in6 *)addr;
        *port_be = s->sin6_port;
        if (IN6_IS_ADDR_V4MAPPED(&s->sin6_addr)) {
            memcpy(&v4, s->sin6_addr.s6_addr + 12, 4);
        } else {
            if (IN6_IS_ADDR_UNSPECIFIED(&s->sin6_addr)) return 0;
            if (IN6_IS_ADDR_LOOPBACK(&s->sin6_addr) && !opt_loopback) return 0;
            if (proxy_family == AF_INET6 && *port_be == proxy_port &&
                memcmp(&s->sin6_addr, &proxy_v6, sizeof proxy_v6) == 0) return 0;
            return inet_ntop(AF_INET6, &s->sin6_addr, host, hostlen) != NULL;
        }
    } else {
        return 0;
    }

    if (fake_name_of(v4, host, hostlen)) return 1;
    uint32_t ip = ntohl(v4.s_addr);
    if (ip == 0) return 0;
    if ((ip >> 24) == 127 && !opt_loopback) return 0;
    if (proxy_family == AF_INET && *port_be == proxy_port && v4.s_addr == proxy_v4.s_addr)
        return 0;
    return inet_ntop(AF_INET, &v4, host, hostlen) != NULL;
}

int connect(int fd, const struct sockaddr *addr, socklen_t len) {
    ensure_init();
    if (!real_connect) { errno = ENOSYS; return -1; }
    if (!enabled || !addr || (addr->sa_family != AF_INET && addr->sa_family != AF_INET6))
        return real_connect(fd, addr, len);

    int type;
    socklen_t tlen = sizeof type;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &tlen) < 0 || type != SOCK_STREAM)
        return real_connect(fd, addr, len);

    char host[256];
    uint16_t port_be;
    if (!proxy_target(addr, len, host, sizeof host, &port_be))
        return real_connect(fd, addr, len);

    /* Build the proxy address in the socket's own family. */
    struct sockaddr_storage pa;
    socklen_t plen;
    memset(&pa, 0, sizeof pa);
    if (addr->sa_family == AF_INET) {
        if (proxy_family != AF_INET) { errno = ENETUNREACH; return -1; }
        struct sockaddr_in *p = (struct sockaddr_in *)&pa;
        p->sin_family = AF_INET;
        p->sin_addr = proxy_v4;
        p->sin_port = proxy_port;
        plen = sizeof *p;
    } else {
        struct sockaddr_in6 *p = (struct sockaddr_in6 *)&pa;
        p->sin6_family = AF_INET6;
        p->sin6_port = proxy_port;
        if (proxy_family == AF_INET6) {
            p->sin6_addr = proxy_v6;
        } else {                                       /* ::ffff:a.b.c.d */
            p->sin6_addr.s6_addr[10] = 0xff;
            p->sin6_addr.s6_addr[11] = 0xff;
            memcpy(p->sin6_addr.s6_addr + 12, &proxy_v4, 4);
        }
        plen = sizeof *p;
    }

    plog("connect %s:%u via socks5", host, ntohs(port_be));

    /* Do the whole handshake blocking, even on non-blocking sockets: a
       connect() that has already finished is a valid result for those too. */
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) return -1;
    if ((flags & O_NONBLOCK) && fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0) return -1;

    int rc = real_connect(fd, (struct sockaddr *)&pa, plen);
    if (rc == 0) rc = socks5_handshake(fd, host, port_be);
    int saved = errno;
    if (flags & O_NONBLOCK) fcntl(fd, F_SETFL, flags);
    if (rc < 0) {
        plog("  %s:%u failed", host, ntohs(port_be));
        errno = saved;
    }
    return rc < 0 ? -1 : 0;
}
