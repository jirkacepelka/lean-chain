/*
 * c/net_ffi.c
 * Cross-platform length-prefixed TCP framing FFI for LeanChain ($LEAN).
 * Self-contained WinSock2 ABI on Windows (compiles with Lean's bundled clang without
 * external SDK headers) and standard POSIX sockets on Linux/macOS for VPN servers.
 * Enforces a strict 4 MiB anti-DoS frame cap.
 */
#include <lean/lean.h>
#include <stdint.h>
#include <stddef.h>

#define MAX_FRAME_BYTES (4U * 1024U * 1024U)

#ifdef _WIN32
  typedef uintptr_t sock_t;
  #define INVALID_SOCK ((sock_t)(~0ULL))
  #define AF_INET_V 2
  #define SOCK_STREAM_V 1
  #define SOL_SOCKET_V 0xffff
  #define SO_REUSEADDR_V 0x0004

  typedef struct { uint8_t data[408]; } wsadata_t;
  typedef struct {
      uint16_t sin_family;
      uint16_t sin_port;
      uint32_t sin_addr;
      uint8_t  sin_zero[8];
  } sockaddr_in_t;

  __declspec(dllimport) int __stdcall WSAStartup(uint16_t wVersionRequested, wsadata_t *lpWSAData);
  __declspec(dllimport) sock_t __stdcall socket(int af, int type, int protocol);
  __declspec(dllimport) int __stdcall setsockopt(sock_t s, int level, int optname, const char *optval, int optlen);
  __declspec(dllimport) int __stdcall bind(sock_t s, const void *name, int namelen);
  __declspec(dllimport) int __stdcall listen(sock_t s, int backlog);
  __declspec(dllimport) sock_t __stdcall accept(sock_t s, void *addr, int *addrlen);
  __declspec(dllimport) int __stdcall connect(sock_t s, const void *name, int namelen);
  __declspec(dllimport) int __stdcall send(sock_t s, const char *buf, int len, int flags);
  __declspec(dllimport) int __stdcall recv(sock_t s, char *buf, int len, int flags);
  __declspec(dllimport) int __stdcall closesocket(sock_t s);
  #define CLOSE_SOCK closesocket
#else
  typedef int sock_t;
  #define INVALID_SOCK (-1)
  #define AF_INET_V 2
  #define SOCK_STREAM_V 1
  #define SOL_SOCKET_V 1
  #define SO_REUSEADDR_V 2

  typedef struct {
      uint16_t sin_family;
      uint16_t sin_port;
      uint32_t sin_addr;
      uint8_t  sin_zero[8];
  } sockaddr_in_t;

  extern int socket(int domain, int type, int protocol);
  extern int setsockopt(int sockfd, int level, int optname, const void *optval, uint32_t optlen);
  extern int bind(int sockfd, const void *addr, uint32_t addrlen);
  extern int listen(int sockfd, int backlog);
  extern int accept(int sockfd, void *addr, uint32_t *addrlen);
  extern int connect(int sockfd, const void *addr, uint32_t addrlen);
  extern int64_t send(int sockfd, const void *buf, size_t len, int flags);
  extern int64_t recv(int sockfd, void *buf, size_t len, int flags);
  extern int close(int fd);
  #define CLOSE_SOCK close
#endif

static uint16_t to_be16(uint16_t v) {
    return (uint16_t)((v >> 8) | (v << 8));
}

/* Parse IPv4 dotted quad "a.b.c.d" into network byte order (or 0 for "0.0.0.0" / "") */
static int parse_ipv4(const char *s, uint32_t *out_net) {
    if (s == NULL || s[0] == '\0') {
        *out_net = 0;
        return 1;
    }
    uint8_t octets[4] = {0, 0, 0, 0};
    int idx = 0;
    uint32_t cur = 0;
    int has_digit = 0;
    for (const char *p = s; ; p++) {
        char c = *p;
        if (c >= '0' && c <= '9') {
            cur = cur * 10U + (uint32_t)(c - '0');
            if (cur > 255U) return 0;
            has_digit = 1;
        } else if (c == '.' || c == '\0') {
            if (!has_digit || idx >= 4) return 0;
            octets[idx++] = (uint8_t)cur;
            cur = 0;
            has_digit = 0;
            if (c == '\0') break;
        } else {
            return 0;
        }
    }
    if (idx != 4) return 0;
    *out_net = ((uint32_t)octets[0]) |
               ((uint32_t)octets[1] << 8) |
               ((uint32_t)octets[2] << 16) |
               ((uint32_t)octets[3] << 24);
    return 1;
}

static void ensure_net_init(void) {
#ifdef _WIN32
    static int wsa_ready = 0;
    if (!wsa_ready) {
        wsadata_t wsa;
        if (WSAStartup(0x0202, &wsa) == 0) {
            wsa_ready = 1;
        }
    }
#endif
}

static int send_all(sock_t fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = (int)send(fd, (const char *)(buf + sent), (int)(len - sent), 0);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int recv_all(sock_t fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int n = (int)recv(fd, (char *)(buf + got), (int)(len - got), 0);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

LEAN_EXPORT lean_obj_res lean_tcp_listen(b_lean_obj_arg host_obj, uint16_t port, lean_obj_arg world) {
    (void)world;
    ensure_net_init();
    const char *host = lean_string_cstr(host_obj);
    uint32_t ip_net = 0;
    if (!parse_ipv4(host, &ip_net)) {
        return lean_io_result_mk_ok(lean_box_uint64((uint64_t)-1));
    }
    sock_t fd = socket(AF_INET_V, SOCK_STREAM_V, 0);
    if (fd == INVALID_SOCK) {
        return lean_io_result_mk_ok(lean_box_uint64((uint64_t)-1));
    }
    int opt = 1;
    setsockopt(fd, SOL_SOCKET_V, SO_REUSEADDR_V, (const char *)&opt, sizeof(opt));

    sockaddr_in_t addr;
    for (size_t i = 0; i < sizeof(addr); i++) ((uint8_t *)&addr)[i] = 0;
    addr.sin_family = AF_INET_V;
    addr.sin_port = to_be16(port);
    addr.sin_addr = ip_net;

    if (bind(fd, (const void *)&addr, (int)sizeof(addr)) != 0) {
        CLOSE_SOCK(fd);
        return lean_io_result_mk_ok(lean_box_uint64((uint64_t)-1));
    }
    if (listen(fd, 64) != 0) {
        CLOSE_SOCK(fd);
        return lean_io_result_mk_ok(lean_box_uint64((uint64_t)-1));
    }
    return lean_io_result_mk_ok(lean_box_uint64((uint64_t)fd));
}

LEAN_EXPORT lean_obj_res lean_tcp_accept(uint64_t listen_fd, lean_obj_arg world) {
    (void)world;
    ensure_net_init();
    sock_t cfd = accept((sock_t)listen_fd, NULL, NULL);
    if (cfd == INVALID_SOCK) {
        return lean_io_result_mk_ok(lean_box_uint64((uint64_t)-1));
    }
    return lean_io_result_mk_ok(lean_box_uint64((uint64_t)cfd));
}

LEAN_EXPORT lean_obj_res lean_tcp_connect(b_lean_obj_arg host_obj, uint16_t port, lean_obj_arg world) {
    (void)world;
    ensure_net_init();
    const char *host = lean_string_cstr(host_obj);
    uint32_t ip_net = 0;
    if (!parse_ipv4(host, &ip_net)) {
        return lean_io_result_mk_ok(lean_box_uint64((uint64_t)-1));
    }
    sock_t fd = socket(AF_INET_V, SOCK_STREAM_V, 0);
    if (fd == INVALID_SOCK) {
        return lean_io_result_mk_ok(lean_box_uint64((uint64_t)-1));
    }
    sockaddr_in_t addr;
    for (size_t i = 0; i < sizeof(addr); i++) ((uint8_t *)&addr)[i] = 0;
    addr.sin_family = AF_INET_V;
    addr.sin_port = to_be16(port);
    addr.sin_addr = ip_net;
    if (connect(fd, (const void *)&addr, (int)sizeof(addr)) != 0) {
        CLOSE_SOCK(fd);
        return lean_io_result_mk_ok(lean_box_uint64((uint64_t)-1));
    }
    return lean_io_result_mk_ok(lean_box_uint64((uint64_t)fd));
}

LEAN_EXPORT lean_obj_res lean_tcp_send_frame(uint64_t fd, b_lean_obj_arg data, lean_obj_arg world) {
    (void)world;
    size_t len = lean_sarray_size(data);
    if (len > MAX_FRAME_BYTES) {
        return lean_io_result_mk_ok(lean_box(0));
    }
    uint8_t hdr[4];
    hdr[0] = (uint8_t)((len >> 24) & 0xff);
    hdr[1] = (uint8_t)((len >> 16) & 0xff);
    hdr[2] = (uint8_t)((len >> 8) & 0xff);
    hdr[3] = (uint8_t)(len & 0xff);
    if (send_all((sock_t)fd, hdr, 4) != 0) {
        return lean_io_result_mk_ok(lean_box(0));
    }
    if (len > 0 && send_all((sock_t)fd, lean_sarray_cptr(data), len) != 0) {
        return lean_io_result_mk_ok(lean_box(0));
    }
    return lean_io_result_mk_ok(lean_box(1));
}

LEAN_EXPORT lean_obj_res lean_tcp_recv_frame(uint64_t fd, lean_obj_arg world) {
    (void)world;
    uint8_t hdr[4];
    if (recv_all((sock_t)fd, hdr, 4) != 0) {
        return lean_io_result_mk_ok(lean_alloc_sarray(1, 0, 0));
    }
    uint32_t len = ((uint32_t)hdr[0] << 24) |
                   ((uint32_t)hdr[1] << 16) |
                   ((uint32_t)hdr[2] << 8) |
                   (uint32_t)hdr[3];
    if (len == 0 || len > MAX_FRAME_BYTES) {
        return lean_io_result_mk_ok(lean_alloc_sarray(1, 0, 0));
    }
    lean_obj_res out = lean_alloc_sarray(1, len, len);
    if (recv_all((sock_t)fd, lean_sarray_cptr(out), len) != 0) {
        lean_dec_ref(out);
        return lean_io_result_mk_ok(lean_alloc_sarray(1, 0, 0));
    }
    return lean_io_result_mk_ok(out);
}

LEAN_EXPORT lean_obj_res lean_tcp_close(uint64_t fd, lean_obj_arg world) {
    (void)world;
    if (fd != (uint64_t)-1) {
        CLOSE_SOCK((sock_t)fd);
    }
    return lean_io_result_mk_ok(lean_box(0));
}
