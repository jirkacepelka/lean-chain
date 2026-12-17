/*
 * c/storage_ffi.c
 * Configurable Constant-RAM Storage & Bloom Filter FFI for LeanChain ($LEAN).
 *
 * Supports dynamic power-of-two Bloom filter sizing up to multi-GB (e.g. 2048 MiB = 2 GiB
 * = 17.18 billion bits, handling >1.5 billion TXs with negligible false positives!)
 * via OS VirtualAlloc (Windows) / mmap (Linux) — zero libc headers needed under -nostdinc.
 */
#include <lean/lean.h>
#include <stdint.h>
#include <stddef.h>

#ifdef _WIN32
  typedef void *handle_t;
  #define INVALID_H ((handle_t)(uintptr_t)(~0ULL))
  #define MEM_COMMIT_V  0x00001000U
  #define MEM_RESERVE_V 0x00002000U
  #define MEM_RELEASE_V 0x00008000U
  #define PAGE_READWRITE_V 0x04U
  #define GENERIC_WRITE_V 0x40000000U
  #define FILE_SHARE_READ_V 0x00000001U
  #define OPEN_ALWAYS_V 4U
  #define FILE_ATTRIBUTE_NORMAL_V 0x80U
  #define FILE_END_V 2U

  __declspec(dllimport) void * __stdcall VirtualAlloc(void *lpAddress, size_t dwSize, uint32_t flAllocationType, uint32_t flProtect);
  __declspec(dllimport) int __stdcall VirtualFree(void *lpAddress, size_t dwSize, uint32_t dwFreeType);
  __declspec(dllimport) handle_t __stdcall CreateFileA(
      const char *lpFileName, uint32_t dwDesiredAccess, uint32_t dwShareMode,
      void *lpSecurityAttributes, uint32_t dwCreationDisposition,
      uint32_t dwFlagsAndAttributes, handle_t hTemplateFile);
  __declspec(dllimport) uint32_t __stdcall SetFilePointer(
      handle_t hFile, int32_t lDistanceToMove, int32_t *lpDistanceToMoveHigh, uint32_t dwMoveMethod);
  __declspec(dllimport) int __stdcall WriteFile(
      handle_t hFile, const void *lpBuffer, uint32_t nNumberOfBytesToWrite,
      uint32_t *lpNumberOfBytesWritten, void *lpOverlapped);
  __declspec(dllimport) int __stdcall CloseHandle(handle_t hObject);
#else
  #define PROT_READ_V  1
  #define PROT_WRITE_V 2
  #define MAP_PRIVATE_V   0x02
  #define MAP_ANONYMOUS_V 0x20
  #define O_WRONLY_V 1
  #define O_CREAT_V  64
  #define O_APPEND_V 1024

  extern void *mmap(void *addr, size_t length, int prot, int flags, int fd, int64_t offset);
  extern int munmap(void *addr, size_t length);
  extern int open(const char *pathname, int flags, unsigned int mode);
  extern int64_t write(int fd, const void *buf, size_t count);
  extern int close(int fd);
#endif

static uint8_t *g_bloom = NULL;
static uint64_t g_bloom_bytes = 0;
static uint64_t g_bloom_bit_mask = 0;
static uint64_t g_bloom_inserts = 0;
static uint64_t g_disk_bytes_written = 0;

static uint64_t read_u64_le(const uint8_t *p) {
    return ((uint64_t)p[0]) |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

static void free_bloom(void) {
    if (g_bloom != NULL) {
#ifdef _WIN32
        VirtualFree(g_bloom, 0, MEM_RELEASE_V);
#else
        munmap(g_bloom, (size_t)g_bloom_bytes);
#endif
        g_bloom = NULL;
        g_bloom_bytes = 0;
        g_bloom_bit_mask = 0;
    }
}

/* Round down to largest power-of-two MiB (clamped to [1 MiB, 8192 MiB]) */
static uint64_t normalize_mb(uint64_t mb) {
    if (mb < 1) mb = 16;
    if (mb > 8192) mb = 8192;
    uint64_t p = 1;
    while ((p << 1) <= mb) p <<= 1;
    return p;
}

/* Initialize or resize Bloom filter to `size_mb` MiB (power of 2, e.g., 16, 512, 2048, 4096) */
LEAN_EXPORT lean_obj_res lean_bloom_init(uint64_t size_mb, lean_obj_arg world) {
    (void)world;
    free_bloom();
    uint64_t mb = normalize_mb(size_mb);
    uint64_t bytes = mb * 1024ULL * 1024ULL;
#ifdef _WIN32
    void *ptr = VirtualAlloc(NULL, (size_t)bytes, MEM_COMMIT_V | MEM_RESERVE_V, PAGE_READWRITE_V);
    if (ptr != NULL) {
        g_bloom = (uint8_t *)ptr;
        g_bloom_bytes = bytes;
        g_bloom_bit_mask = (bytes * 8ULL) - 1ULL;
        g_bloom_inserts = 0;
    }
#else
    void *ptr = mmap(NULL, (size_t)bytes, PROT_READ_V | PROT_WRITE_V, MAP_PRIVATE_V | MAP_ANONYMOUS_V, -1, 0);
    if (ptr != (void *)(intptr_t)(-1)) {
        g_bloom = (uint8_t *)ptr;
        g_bloom_bytes = bytes;
        g_bloom_bit_mask = (bytes * 8ULL) - 1ULL;
        g_bloom_inserts = 0;
    }
#endif
    return lean_io_result_mk_ok(lean_box_uint64(g_bloom_bytes / (1024ULL * 1024ULL)));
}

/* Legacy reset helper: resets with default 16 MiB if unallocated, or zeroes current size */
LEAN_EXPORT lean_obj_res lean_bloom_reset(lean_obj_arg world) {
    uint64_t cur_mb = (g_bloom_bytes > 0) ? (g_bloom_bytes / (1024ULL * 1024ULL)) : 16ULL;
    return lean_bloom_init(cur_mb, world);
}

LEAN_EXPORT uint8_t lean_bloom_may_contain(b_lean_obj_arg nf) {
    if (g_bloom == NULL || lean_sarray_size(nf) < 32) return 0;
    const uint8_t *p = lean_sarray_cptr(nf);
    for (int i = 0; i < 4; i++) {
        uint64_t bit = read_u64_le(p + i * 8) & g_bloom_bit_mask;
        if ((g_bloom[bit >> 3] & (uint8_t)(1U << (bit & 7U))) == 0) {
            return 0;
        }
    }
    return 1;
}

LEAN_EXPORT lean_obj_res lean_bloom_insert(b_lean_obj_arg nf, lean_obj_arg world) {
    (void)world;
    if (g_bloom != NULL && lean_sarray_size(nf) >= 32) {
        const uint8_t *p = lean_sarray_cptr(nf);
        for (int i = 0; i < 4; i++) {
            uint64_t bit = read_u64_le(p + i * 8) & g_bloom_bit_mask;
            g_bloom[bit >> 3] |= (uint8_t)(1U << (bit & 7U));
        }
        g_bloom_inserts++;
    }
    return lean_io_result_mk_ok(lean_box(0));
}

LEAN_EXPORT lean_obj_res lean_bloom_count(lean_obj_arg world) {
    (void)world;
    return lean_io_result_mk_ok(lean_box_uint64(g_bloom_inserts));
}

/* ---- Cross-platform Append-Only Disk Archive (O(1) RAM streaming) ---- */
LEAN_EXPORT lean_obj_res lean_archive_open(b_lean_obj_arg path_obj, lean_obj_arg world) {
    (void)world;
    const char *path = lean_string_cstr(path_obj);
#ifdef _WIN32
    handle_t h = CreateFileA(path, GENERIC_WRITE_V, FILE_SHARE_READ_V, NULL,
                             OPEN_ALWAYS_V, FILE_ATTRIBUTE_NORMAL_V, NULL);
    if (h == INVALID_H) return lean_io_result_mk_ok(lean_box_uint64((uint64_t)-1));
    SetFilePointer(h, 0, NULL, FILE_END_V);
    return lean_io_result_mk_ok(lean_box_uint64((uint64_t)(uintptr_t)h));
#else
    int fd = open(path, O_WRONLY_V | O_CREAT_V | O_APPEND_V, 0644);
    if (fd < 0) return lean_io_result_mk_ok(lean_box_uint64((uint64_t)-1));
    return lean_io_result_mk_ok(lean_box_uint64((uint64_t)fd));
#endif
}

LEAN_EXPORT lean_obj_res lean_archive_append(uint64_t fd, b_lean_obj_arg data, lean_obj_arg world) {
    (void)world;
    if (fd == (uint64_t)-1) return lean_io_result_mk_ok(lean_box(0));
    size_t len = lean_sarray_size(data);
    if (len == 0) return lean_io_result_mk_ok(lean_box(1));
    const uint8_t *buf = lean_sarray_cptr(data);
#ifdef _WIN32
    uint32_t written = 0;
    int ok = WriteFile((handle_t)(uintptr_t)fd, buf, (uint32_t)len, &written, NULL);
    if (ok && written == (uint32_t)len) {
        g_disk_bytes_written += (uint64_t)written;
        return lean_io_result_mk_ok(lean_box(1));
    }
    return lean_io_result_mk_ok(lean_box(0));
#else
    size_t sent = 0;
    while (sent < len) {
        int64_t n = write((int)fd, buf + sent, len - sent);
        if (n <= 0) return lean_io_result_mk_ok(lean_box(0));
        sent += (size_t)n;
    }
    g_disk_bytes_written += (uint64_t)sent;
    return lean_io_result_mk_ok(lean_box(1));
#endif
}

LEAN_EXPORT lean_obj_res lean_archive_close(uint64_t fd, lean_obj_arg world) {
    (void)world;
    if (fd != (uint64_t)-1) {
#ifdef _WIN32
        CloseHandle((handle_t)(uintptr_t)fd);
#else
        close((int)fd);
#endif
    }
    return lean_io_result_mk_ok(lean_box(0));
}

LEAN_EXPORT lean_obj_res lean_archive_bytes_written(lean_obj_arg world) {
    (void)world;
    return lean_io_result_mk_ok(lean_box_uint64(g_disk_bytes_written));
}
