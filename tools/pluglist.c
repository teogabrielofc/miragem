/*
 * pluglist.c - lista plugins/PluginAttributes do processo Application e
 * extrai/consulta registros de /tmp/ipc/plugins/all.attr.
 *
 * Substitui o helper antigo que lia um endereco fixo da build 15.0.4
 * (0x41d1b188+0x40) sem validar o vetor: em builds novas (15.3.4+), onde o
 * layout/endereco mudou, o count virava lixo e o loop era praticamente
 * infinito. Aqui a descoberta e dinamica (/proc/<pid>/maps + /proc/<pid>/mem),
 * com validacao de bounds, limite de entradas e timeout (alarm).
 *
 * Uso:
 *   pluglist <pid> [vecaddr]              saida compativel com apps.sh
 *   pluglist --diag <pid> [vecaddr]       diagnostico (sem dump de valores)
 *   pluglist --attrs-list <all.attr>
 *   pluglist --attrs-get <all.attr> <id>
 *   pluglist --attrs-field <all.attr> <id> <key>
 *   pluglist --attrs-split <all.attr> <outdir>
 *   pluglist --attrs-diag <all.attr>
 *
 * Build ARM (musl, mesmo padrao dos helpers do plugin-poc):
 *   arm-linux-musleabihf-gcc -O2 -static-pie -o tools/pluglist.arm tools/pluglist.c
 */
#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__)
#error "pluglist assumes little-endian"
#endif

#define MAX_RESULTS 1024
#define MAX_REGIONS 8192
#define MAX_SCAN_BYTES (192u * 1024u * 1024u)
#define MAX_FILE_BYTES (64u * 1024u * 1024u)
#define MAX_TREE_NODES 512
#define MAX_TREE_DEPTH 64
#define MAX_ATTR_SCAN_BYTES (96u * 1024u * 1024u)
#define DISCOVERY_TIMEOUT_SEC 6

struct region {
    uint64_t start, end;
    uint64_t offset;
    int readable;
    int writable;
    int exec;
    char name[160];
};

struct result {
    uint32_t plugin;
    uint32_t ctrl;
    uint32_t attr;
    uint32_t f8[8];
    char id[128];
};

struct attrrec {
    size_t start;
    size_t end; /* inclusive */
    char id[128];
};

static struct region regions[MAX_REGIONS];
static int nregions;
static int memfd = -1;
static volatile sig_atomic_t timed_out;
static uint64_t deadline_ms;
static uint64_t dbg_scanned, dbg_cands, dbg_rdfail;

static uint32_t rd32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

static int time_up(void) {
    if (timed_out) return 1;
    if (deadline_ms && mono_ms() >= deadline_ms) { timed_out = 1; return 1; }
    return 0;
}

static void on_alarm(int sig) {
    (void)sig;
    timed_out = 1;
}

static int in_region(uint64_t addr, uint64_t len) {
    int i;
    if (addr < 0x1000) return 0;
    if (addr + len < addr) return 0;
    for (i = 0; i < nregions; i++) {
        if (!regions[i].readable) continue;
        if (addr >= regions[i].start && addr + len <= regions[i].end)
            return 1;
    }
    return 0;
}

static int rd_mem(uint32_t addr, void *buf, size_t n) {
    ssize_t r;
    size_t got = 0;
    unsigned char *p = (unsigned char *)buf;
    if (time_up()) return -1;
    if (!in_region(addr, n)) return -1;
    while (got < n) {
        r = pread(memfd, p + got, n - got, (off_t)(addr + got));
        if (r < 0) {
            if (errno == EINTR) {
                if (timed_out) return -1;
                continue;
            }
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int rd32_mem(uint32_t addr, uint32_t *out) {
    unsigned char b[4];
    if (rd_mem(addr, b, 4) != 0) return -1;
    *out = rd32(b);
    return 0;
}

static int load_maps(int pid) {
    char path[64], line[1024];
    FILE *f;
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    f = fopen(path, "r");
    if (!f) return -1;
    nregions = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long s = 0, e = 0, off = 0, dev = 0, ino = 0;
        char perms[16] = "", name[160] = "";
        int n;
        if (nregions >= MAX_REGIONS) break;
        n = sscanf(line, "%llx-%llx %15s %llx %llx %llx %159[^\n]",
                   &s, &e, perms, &off, &dev, &ino, name);
        if (n < 5) continue;
        if (n < 6) name[0] = 0;
        if (e <= s) continue;
        regions[nregions].start = (uint64_t)s;
        regions[nregions].end = (uint64_t)e;
        regions[nregions].offset = (uint64_t)off;
        regions[nregions].readable = (perms[0] == 'r');
        regions[nregions].writable = (perms[1] == 'w');
        regions[nregions].exec = (perms[2] == 'x');
        while (name[0] == ' ') memmove(name, name + 1, strlen(name));
        size_t l = strlen(name);
        while (l && (name[l - 1] == ' ' || name[l - 1] == '\n' || name[l - 1] == '\r'))
            name[--l] = 0;
        snprintf(regions[nregions].name, sizeof(regions[nregions].name), "%s", name);
        nregions++;
    }
    fclose(f);
    return nregions ? 0 : -1;
}

static int valid_id(const char *s, size_t len) {
    size_t i;
    if (len < 1 || len >= 128) return 0;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-' || c == '+'))
            return 0;
    }
    return 1;
}

static int valid_key(const char *s, size_t len) {
    size_t i;
    if (len < 1 || len >= 256) return 0;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7e) return 0;
    }
    return 1;
}

/* Le um std::string no layout observado (ptr +0, len +4, SSO/buffer +8). */
static int read_str_obj(uint32_t obj, char *out, size_t outcap,
                        uint32_t *out_ptr, uint32_t *out_len) {
    unsigned char b[24];
    uint32_t ptr, len;
    if (outcap == 0) return -1;
    out[0] = 0;
    if (!in_region(obj, 24)) return -1;
    if (rd_mem(obj, b, 24) != 0) return -1;
    ptr = rd32(b);
    len = rd32(b + 4);
    if (out_ptr) *out_ptr = ptr;
    if (out_len) *out_len = len;
    if (len == 0) return 0;
    if (len >= outcap || ptr < 0x1000) return -1;
    if (rd_mem(ptr, out, len) != 0) return -1;
    out[len] = 0;
    return 0;
}

struct tree_ctx {
    int nodes;
    int keys;
    int known;
};

static int walk_tree(uint32_t node, int depth, struct tree_ctx *ctx) {
    unsigned char b[0x40];
    uint32_t left, right;
    char key[256];
    uint32_t klen = 0;
    if (node == 0) return 0;
    if (depth > MAX_TREE_DEPTH) return -1;
    if (ctx->nodes >= MAX_TREE_NODES) return -1;
    if ((node & 3) != 0) return -1;
    if (!in_region(node, 0x40)) return -1;
    if (rd_mem(node, b, 0x40) != 0) return -1;
    ctx->nodes++;
    left = rd32(b + 8);
    right = rd32(b + 0xc);
    if (read_str_obj(node + 0x10, key, sizeof(key), NULL, &klen) != 0) return -1;
    if (!valid_key(key, klen)) return -1;
    ctx->keys++;
    if (!strcmp(key, "title") || !strcmp(key, "classification") ||
        !strcmp(key, "has_ui") || !strcmp(key, "_pkg_path") ||
        !strcmp(key, "hidden"))
        ctx->known++;
    if (walk_tree(left, depth + 1, ctx) != 0) return -1;
    if (walk_tree(right, depth + 1, ctx) != 0) return -1;
    return 0;
}

static int validate_attr(uint32_t attr, char *id_out, size_t idcap, int strict) {
    unsigned char hdr[0x180];
    uint32_t root;
    uint32_t idlen = 0;
    char id[160];
    struct tree_ctx ctx;
    if ((attr & 3) != 0) return 0;
    if (!in_region(attr, sizeof(hdr))) return 0;
    if (rd_mem(attr, hdr, sizeof(hdr)) != 0) return 0;
    root = rd32(hdr + 0x10);
    if (!root || (root & 3) != 0) return 0;
    memset(&ctx, 0, sizeof(ctx));
    if (walk_tree(root, 0, &ctx) != 0) return 0;
    if (ctx.keys < 1) return 0;
    if (strict && (ctx.keys < 2 || ctx.known < 1)) return 0;
    if (read_str_obj(attr + 0x164, id, sizeof(id), NULL, &idlen) != 0) return 0;
    if (!valid_id(id, idlen)) return 0;
    if (id_out && idcap) {
        size_t cl = strlen(id);
        if (cl >= idcap) cl = idcap - 1;
        memcpy(id_out, id, cl);
        id_out[cl] = 0;
    }
    return 1;
}

static int try_vector(uint32_t vecaddr, struct result *out, int maxout, int *out_count,
                      uint32_t *out_begin, uint32_t *out_end, uint32_t *out_cap,
                      int *out_nonnull) {
    uint32_t v[3], begin, end, cap;
    uint64_t cnt, total;
    int i, valid = 0, nonnull = 0;
    if ((vecaddr & 3) != 0) return 0;
    if (rd_mem(vecaddr, v, sizeof(v)) != 0) return 0;
    begin = v[0];
    end = v[1];
    cap = v[2];
    if (begin < 0x1000 || end <= begin || cap < end) return 0;
    if ((begin & 3) != 0 || ((end - begin) & 7) != 0) return 0;
    cnt = (uint64_t)(end - begin) / 8u;
    if (cnt < 1 || cnt > MAX_RESULTS) return 0;
    if ((uint64_t)cap - begin > 64u * 1024u * 1024u) return 0;
    total = end - begin;
    if (!in_region(begin, total)) return 0;
    for (i = 0; i < (int)cnt; i++) {
        unsigned char ent[8];
        uint32_t plugin, ctrl, attr = 0;
        char id[128] = "";
        if (time_up()) return 0;
        if (rd_mem(begin + (uint32_t)i * 8u, ent, 8) != 0) break;
        plugin = rd32(ent);
        ctrl = rd32(ent + 4);
        if (plugin == 0) continue;
        nonnull++;
        if (in_region(plugin, 0x100) && rd32_mem(plugin + 0xfc, &attr) == 0 &&
            validate_attr(attr, id, sizeof(id), 0)) {
            unsigned char f8buf[32];
            if (rd_mem(plugin + 0x08, f8buf, 32) != 0)
                memset(f8buf, 0, sizeof(f8buf));
            if (valid < maxout) {
                out[valid].plugin = plugin;
                out[valid].ctrl = ctrl;
                out[valid].attr = attr;
                memcpy(out[valid].f8, f8buf, sizeof(out[valid].f8));
                memcpy(out[valid].id, id, sizeof(id));
                valid++;
            }
        }
    }
    if (valid < 1) return 0;
    if (nonnull > 0 && valid * 2 < nonnull) return 0;
    if (out_count) *out_count = valid;
    if (out_begin) *out_begin = begin;
    if (out_end) *out_end = end;
    if (out_cap) *out_cap = cap;
    if (out_nonnull) *out_nonnull = nonnull;
    return valid;
}

static int result_has_id(const struct result *r, int n, const char *id) {
    int i;
    for (i = 0; i < n; i++)
        if (!strcmp(r[i].id, id)) return 1;
    return 0;
}


static int scan_vectors(struct result *out, int maxout, uint32_t *best_vec,
                        uint32_t *best_begin, uint32_t *best_end, uint32_t *best_cap) {
    struct result cand[MAX_RESULTS];
    int best = 0;
    uint64_t scanned = 0;
    int pass, i;
    *best_vec = 0; *best_begin = 0; *best_end = 0; *best_cap = 0;
    /* 0: libUILib/Application data first; 1: demais rw (heap/stack/anon) */
    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < nregions; i++) {
            uint64_t rstart = regions[i].start, rend = regions[i].end;
            int is_lib = strstr(regions[i].name, "libUILib") != NULL ||
                         strstr(regions[i].name, "Application") != NULL ||
                         strstr(regions[i].name, "libRoku") != NULL;
            uint64_t pos;
            if (!regions[i].readable || !regions[i].writable) continue;
            if (rstart > 0xffffffffULL) continue;
            if (rend > 0x100000000ULL) rend = 0x100000000ULL;
            if (rend <= rstart) continue;
            if (strstr(regions[i].name, "[vvar]") || strstr(regions[i].name, "[vdso]") ||
                strstr(regions[i].name, "[vsyscall]"))
                continue;
            if (pass == 0 && !is_lib) continue;
            if (pass == 1 && is_lib) continue;
            /* Ignora mappings de devices; heaps anonimos sao aceitos. */
            if (strncmp(regions[i].name, "/dev/", 5) == 0) continue;
            pos = rstart & ~3ULL;
            while (pos < rend) {
                unsigned char buf[65536 + 16];
                size_t want = (size_t)(rend - pos);
                size_t off;
                if (want > 65536) want = 65536;
                if (scanned + want > MAX_SCAN_BYTES) break;
                if (time_up()) return best;
                if (rd_mem((uint32_t)pos, buf, want) != 0) {
                    dbg_rdfail++;
                    pos += want;
                    continue;
                }
                scanned += want;
                dbg_scanned += want;
                for (off = 0; off + 12 <= want; off += 4) {
                    uint32_t begin, end, cap, cbe = 0, cee = 0, cce = 0;
                    uint64_t cnt;
                    begin = rd32(buf + off);
                    end = rd32(buf + off + 4);
                    cap = rd32(buf + off + 8);
                    if (begin < 0x1000 || end <= begin || cap < end) continue;
                    if ((begin & 3) || ((end - begin) & 7)) continue;
                    cnt = (uint64_t)(end - begin) / 8u;
                    if (cnt < 1 || cnt > MAX_RESULTS) continue;
                    if ((uint64_t)cap - begin > 64u * 1024u * 1024u) continue;
                    if (!in_region(begin, end - begin)) continue;
                    if ((off & 0xfff) == 0 && time_up()) return best;
                    {
                        int cnn = 0;
                        int n;
                        dbg_cands++;
                        n = try_vector((uint32_t)pos + (uint32_t)off, cand, MAX_RESULTS, NULL,
                                           &cbe, &cee, &cce, &cnn);
                        if (n > best && n <= maxout) {
                            best = n;
                            *best_vec = (uint32_t)pos + (uint32_t)off;
                            *best_begin = cbe;
                            *best_end = cee;
                            *best_cap = cce;
                            memcpy(out, cand, (size_t)n * sizeof(cand[0]));
                            if (best >= 16 || (best >= 4 && result_has_id(out, best, "dev"))) {
                                return best;
                            }
                        }
                    }
                }
                pos += want;
            }
        }
        if (best >= 1) return best;
    }
    return best;
}

static int scan_attrs_direct(struct result *out, int maxout) {
    uint64_t scanned = 0;
    int pass, i;
    int count = 0;
    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < nregions; i++) {
            uint64_t rstart = regions[i].start, rend = regions[i].end;
            int is_lib = strstr(regions[i].name, "libUILib") != NULL ||
                         strstr(regions[i].name, "Application") != NULL;
            uint32_t pos;
            if (!regions[i].readable || !regions[i].writable) continue;
            if (rstart > 0xffffffffULL) continue;
            if (rend > 0x100000000ULL) rend = 0x100000000ULL;
            if (rend <= rstart) continue;
            if (strstr(regions[i].name, "[vvar]") || strstr(regions[i].name, "[vdso]") ||
                strstr(regions[i].name, "[vsyscall]") || strncmp(regions[i].name, "/dev/", 5) == 0)
                continue;
            if (pass == 0 && !is_lib) continue;
            if (pass == 1 && is_lib) continue;
            pos = (uint32_t)(rstart & ~3ULL);
            while ((uint64_t)pos < rend) {
                unsigned char buf[65536 + 0x200];
                size_t want = (size_t)(rend - (uint64_t)pos);
                size_t off, scan_end, advance;
                if (want > 65536 + 0x200) want = 65536 + 0x200;
                if (want < 0x180) break;
                if (scanned + want > MAX_ATTR_SCAN_BYTES) break;
                if (time_up()) return count;
                if (rd_mem(pos, buf, want) != 0) { pos += 0x1000; continue; }
                scanned += want;
                scan_end = want - 0x180;
                for (off = 0; off <= scan_end; off += 4) {
                    uint32_t attr = pos + (uint32_t)off;
                    uint32_t idptr = rd32(buf + off + 0x164);
                    uint32_t idlen = rd32(buf + off + 0x168);
                    char id[160];
                    if ((off & 0xfff) == 0 && time_up()) return count;
                    if (idlen < 2 || idlen >= 64) continue;
                    if (idptr < 0x1000 || !in_region(idptr, (uint64_t)idlen + 1)) continue;
                    if (rd_mem(idptr, id, idlen + 1) != 0) continue;
                    id[idlen] = 0;
                    if (!valid_id(id, idlen)) continue;
                    {
                        char vid[160];
                        int dup = 0, k;
                        if (!validate_attr(attr, vid, sizeof(vid), 1)) continue;
                        if (strcmp(vid, id) != 0) continue;
                        for (k = 0; k < count; k++) {
                            if (out[k].attr == attr || !strcmp(out[k].id, id)) { dup = 1; break; }
                        }
                        if (dup) continue;
                        if (count < maxout) {
                            memset(&out[count], 0, sizeof(out[count]));
                            out[count].attr = attr;
                            {
                                size_t il = strlen(id);
                                if (il >= sizeof(out[count].id)) il = sizeof(out[count].id) - 1;
                                memcpy(out[count].id, id, il);
                                out[count].id[il] = 0;
                            }
                            count++;
                        }
                    }
                }
                advance = (want > 0x200) ? (want - 0x200) : 0;
                advance &= ~3u;
                if (advance == 0) break;
                pos += (uint32_t)advance;
            }
        }
        if (count > 0) return count;
    }
    return count;
}

/* ------------------------------------------------------------------ */
/* all.attr parser: extrai objetos JSON concatenados com "_id"        */
/* ------------------------------------------------------------------ */

struct filebuf {
    unsigned char *data;
    size_t len;
};

static int read_file_all(const char *path, struct filebuf *fb) {
    int fd;
    struct stat st;
    unsigned char *buf;
    size_t got = 0;
    memset(fb, 0, sizeof(*fb));
    fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (uint64_t)st.st_size > MAX_FILE_BYTES) {
        close(fd);
        return -1;
    }
    if (st.st_size == 0) { close(fd); fb->data = malloc(1); return fb->data ? 0 : -1; }
    buf = (unsigned char *)malloc((size_t)st.st_size + 1);
    if (!buf) { close(fd); return -1; }
    while (got < (size_t)st.st_size) {
        ssize_t r = read(fd, buf + got, (size_t)st.st_size - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf); close(fd); return -1;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = 0;
    fb->data = buf;
    fb->len = got;
    return 0;
}

static int json_match_object(const unsigned char *buf, size_t size, size_t start, size_t *end) {
    int depth = 0, instr = 0, esc = 0;
    size_t i;
    if (start >= size || buf[start] != '{') return -1;
    for (i = start; i < size; i++) {
        unsigned char c = buf[i];
        if (instr) {
            if (esc) esc = 0;
            else if (c == '\\') esc = 1;
            else if (c == '"') instr = 0;
        } else {
            if (c == '"') instr = 1;
            else if (c == '{') depth++;
            else if (c == '}') {
                depth--;
                if (depth == 0) { *end = i; return 0; }
                if (depth < 0) return -1;
            }
        }
    }
    return -1;
}

static int json_parse_string(const unsigned char *buf, size_t size, size_t pos,
                             size_t *raw_start, size_t *raw_len, size_t *next) {
    size_t i;
    if (pos >= size || buf[pos] != '"') return -1;
    *raw_start = pos + 1;
    for (i = pos + 1; i < size; i++) {
        if (buf[i] == '\\') {
            if (i + 1 >= size) return -1;
            i++;
            continue;
        }
        if (buf[i] == '"') {
            *raw_len = i - (pos + 1);
            *next = i + 1;
            return 0;
        }
    }
    return -1;
}

static int json_skip_ws(const unsigned char *buf, size_t size, size_t *pos) {
    while (*pos < size && (buf[*pos] == ' ' || buf[*pos] == '\t' ||
                           buf[*pos] == '\r' || buf[*pos] == '\n'))
        (*pos)++;
    return *pos < size ? 0 : -1;
}

static int json_skip_compound(const unsigned char *buf, size_t size, size_t pos, size_t *next) {
    if (pos >= size) return -1;
    if (buf[pos] == '{') {
        size_t e;
        if (json_match_object(buf, size, pos, &e) != 0) return -1;
        *next = e + 1;
        return 0;
    }
    if (buf[pos] == '[') {
        int depth = 0, instr = 0, esc = 0;
        size_t i;
        for (i = pos; i < size; i++) {
            unsigned char c = buf[i];
            if (instr) {
                if (esc) esc = 0;
                else if (c == '\\') esc = 1;
                else if (c == '"') instr = 0;
            } else {
                if (c == '"') instr = 1;
                else if (c == '[') depth++;
                else if (c == ']') {
                    depth--;
                    if (depth == 0) { *next = i + 1; return 0; }
                    if (depth < 0) return -1;
                }
            }
        }
        return -1;
    }
    return -1;
}

static int json_skip_value(const unsigned char *buf, size_t size, size_t pos, size_t limit, size_t *next) {
    size_t i;
    if (pos >= limit) return -1;
    if (buf[pos] == '"') {
        size_t rs, rl, nx;
        if (json_parse_string(buf, size, pos, &rs, &rl, &nx) != 0) return -1;
        *next = nx;
        return 0;
    }
    if (buf[pos] == '{' || buf[pos] == '[') return json_skip_compound(buf, size, pos, next);
    for (i = pos; i < limit; i++) {
        if (buf[i] == ',' || buf[i] == '}' || buf[i] == ']' ||
            buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\r' || buf[i] == '\n')
            break;
    }
    if (i == pos) return -1;
    *next = i;
    return 0;
}

/* Procura key de primeiro nivel no objeto [start,end] e devolve valor string bruto. */
static int json_find_string_field(const unsigned char *buf, size_t size,
                                  size_t start, size_t end, const char *want,
                                  size_t *val_start, size_t *val_len) {
    size_t p = start + 1;
    if (start >= size || buf[start] != '{') return -1;
    while (p <= end && p < size) {
        size_t ks, kl, nx, vs, vl;
        if (json_skip_ws(buf, size, &p) != 0) return -1;
        if (p > end) return -1;
        if (buf[p] == '}') return -1;
        if (buf[p] == ',') { p++; continue; }
        if (json_parse_string(buf, size, p, &ks, &kl, &nx) != 0) return -1;
        p = nx;
        if (json_skip_ws(buf, size, &p) != 0 || p > end || buf[p] != ':') return -1;
        p++;
        if (json_skip_ws(buf, size, &p) != 0 || p > end) return -1;
        if (buf[p] == '"') {
            if (json_parse_string(buf, size, p, &vs, &vl, &nx) != 0) return -1;
            if (kl == strlen(want) && !memcmp(buf + ks, want, kl)) {
                *val_start = vs;
                *val_len = vl;
                return 0;
            }
            p = nx;
        } else {
            if (p < end && (buf[p] == '{' || buf[p] == '[')) {
                if (json_skip_compound(buf, size, p, &nx) != 0) return -1;
                p = nx;
            } else {
                if (json_skip_value(buf, size, p, end + 1, &nx) != 0) return -1;
                p = nx;
            }
        }
    }
    return -1;
}

static int extract_records(const struct filebuf *fb, struct attrrec **out_recs, size_t *out_n) {
    size_t cap = 0, n = 0;
    struct attrrec *recs = NULL;
    size_t i = 0;
    while (i < fb->len) {
        if (fb->data[i] == '{') {
            size_t j = i + 1;
            while (j < fb->len && (fb->data[j] == ' ' || fb->data[j] == '\t' ||
                                   fb->data[j] == '\r' || fb->data[j] == '\n'))
                j++;
            if (j < fb->len && fb->data[j] == '"') {
                size_t end;
                if (json_match_object(fb->data, fb->len, i, &end) == 0) {
                    size_t vs, vl;
                    if (json_find_string_field(fb->data, fb->len, i, end, "_id", &vs, &vl) == 0 &&
                        valid_id((const char *)fb->data + vs, vl)) {
                        if (n == cap) {
                            size_t ncap = cap ? cap * 2 : 64;
                            struct attrrec *nr = (struct attrrec *)realloc(recs, ncap * sizeof(*recs));
                            if (!nr) { free(recs); return -1; }
                            recs = nr; cap = ncap;
                        }
                        recs[n].start = i;
                        recs[n].end = end;
                        memset(recs[n].id, 0, sizeof(recs[n].id));
                        memcpy(recs[n].id, fb->data + vs, vl);
                        recs[n].id[vl] = 0;
                        n++;
                        i = end + 1;
                        continue;
                    }
                }
            }
        }
        i++;
    }
    *out_recs = recs;
    *out_n = n;
    return 0;
}

static int write_object_normalized(FILE *f, const unsigned char *buf, size_t start, size_t end) {
    int instr = 0, esc = 0;
    size_t i;
    if (fputc('{', f) == EOF) return -1;
    for (i = start + 1; i <= end; i++) {
        unsigned char c = buf[i];
        if (instr) {
            if (esc) esc = 0;
            else if (c == '\\') esc = 1;
            else if (c == '"') instr = 0;
            if (fputc(c, f) == EOF) return -1;
        } else {
            if (c == '"') { instr = 1; if (fputc(c, f) == EOF) return -1; }
            else if (c == '\r' || c == '\n' || c == '\t') {
                if (fputc(' ', f) == EOF) return -1;
            } else {
                if (fputc(c, f) == EOF) return -1;
            }
        }
    }
    if (fputc('\n', f) == EOF) return -1;
    return 0;
}

static int decode_json_string(const unsigned char *raw, size_t len, char *out, size_t outcap) {
    size_t i, o = 0;
    if (!outcap) return 0;
    for (i = 0; i < len && o + 1 < outcap; i++) {
        unsigned char c = raw[i];
        if (c != '\\') {
            if (c != 0) out[o++] = (char)c;
            continue;
        }
        if (++i >= len) break;
        c = raw[i];
        switch (c) {
            case '"': out[o++] = '"'; break;
            case '\\': out[o++] = '\\'; break;
            case '/': out[o++] = '/'; break;
            case 'b': out[o++] = '\b'; break;
            case 'f': out[o++] = '\f'; break;
            case 'n': out[o++] = '\n'; break;
            case 'r': out[o++] = '\r'; break;
            case 't': out[o++] = '\t'; break;
            case 'u': {
                unsigned v = 0;
                int k;
                if (i + 4 >= len) break;
                for (k = 1; k <= 4; k++) {
                    unsigned char h = raw[i + (size_t)k];
                    v <<= 4;
                    if (h >= '0' && h <= '9') v |= (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f') v |= (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') v |= (unsigned)(h - 'A' + 10);
                    else { v = 0; break; }
                }
                i += 4;
                if (v != 0) {
                    if (v < 0x80) out[o++] = (char)v;
                    else if (v < 0x800) {
                        if (o + 2 >= outcap) break;
                        out[o++] = (char)(0xc0 | (v >> 6));
                        out[o++] = (char)(0x80 | (v & 0x3f));
                    } else {
                        if (o + 3 >= outcap) break;
                        out[o++] = (char)(0xe0 | (v >> 12));
                        out[o++] = (char)(0x80 | ((v >> 6) & 0x3f));
                        out[o++] = (char)(0x80 | (v & 0x3f));
                    }
                }
                break;
            }
            default: out[o++] = (char)c; break;
        }
    }
    out[o] = 0;
    return (int)o;
}

static int cmd_attrs_list(const char *path) {
    struct filebuf fb;
    struct attrrec *recs = NULL;
    size_t n = 0, i;
    if (read_file_all(path, &fb) != 0) {
        fprintf(stderr, "pluglist: nao consegui ler %s\n", path);
        return 1;
    }
    if (extract_records(&fb, &recs, &n) != 0) { free(fb.data); return 1; }
    for (i = 0; i < n; i++) printf("%s\n", recs[i].id);
    free(recs); free(fb.data);
    return n ? 0 : 2;
}

static int cmd_attrs_get(const char *path, const char *id) {
    struct filebuf fb;
    struct attrrec *recs = NULL;
    size_t n = 0, i;
    int found = 0;
    if (read_file_all(path, &fb) != 0) return 1;
    if (extract_records(&fb, &recs, &n) != 0) { free(fb.data); return 1; }
    for (i = 0; i < n; i++) {
        if (!strcmp(recs[i].id, id)) {
            write_object_normalized(stdout, fb.data, recs[i].start, recs[i].end);
            found = 1;
        }
    }
    free(recs); free(fb.data);
    return found ? 0 : 2;
}

static int cmd_attrs_field(const char *path, const char *id, const char *key) {
    struct filebuf fb;
    struct attrrec *recs = NULL;
    size_t n = 0, i, vs = 0, vl = 0;
    int found = 0;
    char decoded[4096];
    if (read_file_all(path, &fb) != 0) return 1;
    if (extract_records(&fb, &recs, &n) != 0) { free(fb.data); return 1; }
    for (i = 0; i < n; i++) {
        if (strcmp(recs[i].id, id)) continue;
        if (json_find_string_field(fb.data, fb.len, recs[i].start, recs[i].end,
                                   key, &vs, &vl) == 0) {
            decode_json_string(fb.data + vs, vl, decoded, sizeof(decoded));
            printf("%s\n", decoded);
            found = 1;
        }
    }
    free(recs); free(fb.data);
    return found ? 0 : 2;
}

static int cmd_attrs_split(const char *path, const char *outdir) {
    struct filebuf fb;
    struct attrrec *recs = NULL;
    size_t n = 0, i;
    DIR *d;
    struct dirent *de;
    char tmppath[PATH_MAX], dstpath[PATH_MAX];
    int written = 0;
    if (read_file_all(path, &fb) != 0) {
        fprintf(stderr, "pluglist: nao consegui ler %s\n", path);
        return 1;
    }
    if (extract_records(&fb, &recs, &n) != 0 || n == 0) {
        free(recs); free(fb.data);
        fprintf(stderr, "pluglist: nenhum registro com _id em %s\n", path);
        return 2;
    }
    if (mkdir(outdir, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "pluglist: nao consegui criar %s\n", outdir);
        free(recs); free(fb.data);
        return 1;
    }
    d = opendir(outdir);
    if (!d) { free(recs); free(fb.data); return 1; }
    while ((de = readdir(d)) != NULL) {
        size_t l = strlen(de->d_name);
        if (l > 5 && !strcmp(de->d_name + l - 5, ".attr")) {
            snprintf(tmppath, sizeof(tmppath), "%s/%s", outdir, de->d_name);
            unlink(tmppath);
        }
    }
    closedir(d);
    for (i = 0; i < n; i++) {
        FILE *f;
        if (!valid_id(recs[i].id, strlen(recs[i].id))) continue;
        if (!strcmp(recs[i].id, ".") || !strcmp(recs[i].id, "..")) continue;
        snprintf(tmppath, sizeof(tmppath), "%s/.tmp.%s.%ld", outdir, recs[i].id, (long)getpid());
        snprintf(dstpath, sizeof(dstpath), "%s/%s.attr", outdir, recs[i].id);
        f = fopen(tmppath, "wb");
        if (!f) continue;
        if (write_object_normalized(f, fb.data, recs[i].start, recs[i].end) != 0) {
            fclose(f); unlink(tmppath); continue;
        }
        fclose(f);
        chmod(tmppath, 0644);
        if (rename(tmppath, dstpath) == 0) written++;
        else unlink(tmppath);
    }
    printf("attrs=%d\n", written);
    free(recs); free(fb.data);
    return written ? 0 : 2;
}

static int cmd_attrs_diag(const char *path) {
    struct filebuf fb;
    struct attrrec *recs = NULL;
    size_t n = 0, i;
    size_t nonprint = 0;
    if (read_file_all(path, &fb) != 0) {
        fprintf(stderr, "pluglist: nao consegui ler %s\n", path);
        return 1;
    }
    if (extract_records(&fb, &recs, &n) != 0) { free(fb.data); return 1; }
    for (i = 0; i < fb.len; i++) {
        unsigned char c = fb.data[i];
        if (c != 0 && (c < 0x20 || c > 0x7e) && c != '\n' && c != '\r' && c != '\t')
            nonprint++;
    }
    printf("file=%s bytes=%zu records=%zu nonprint_bytes=%zu\n",
           path, fb.len, n, nonprint);
    for (i = 0; i < n; i++) {
        printf("record[%zu] offset=%zu length=%zu id=%s\n",
               i, recs[i].start, recs[i].end - recs[i].start + 1, recs[i].id);
    }
    free(recs); free(fb.data);
    return n ? 0 : 2;
}

static void usage(FILE *f) {
    fprintf(f,
        "uso:\n"
        "  pluglist <pid> [vecaddr]\n"
        "  pluglist --diag <pid> [vecaddr]\n"
        "  pluglist --attrs-list <all.attr>\n"
        "  pluglist --attrs-get <all.attr> <id>\n"
        "  pluglist --attrs-field <all.attr> <id> <key>\n"
        "  pluglist --attrs-split <all.attr> <outdir>\n"
        "  pluglist --attrs-diag <all.attr>\n");
}

static void print_results(const struct result *res, int n, int have_vec,
                          uint32_t vecaddr, uint32_t begin, uint32_t end, uint32_t cap,
                          int nonnull, int direct) {
    int i;
    if (have_vec) {
        printf("vec addr=%08x begin=%08x end=%08x cap=%08x count=%d valid=%d nonnull=%d\n",
               vecaddr, begin, end, cap, (int)((end - begin) / 8u), n, nonnull);
    } else if (direct) {
        printf("attrs found=%d mode=direct\n", n);
    }
    for (i = 0; i < n; i++) {
        printf("[%02d] ptr=%08x ctrl=%08x attr=%08x id='%s' f8=%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x\n",
               i, res[i].plugin, res[i].ctrl, res[i].attr, res[i].id,
               res[i].f8[0], res[i].f8[1], res[i].f8[2], res[i].f8[3],
               res[i].f8[4], res[i].f8[5], res[i].f8[6], res[i].f8[7]);
    }
}

static int run_process_mode(int pid, int have_explicit, uint32_t explicit_addr, int diag) {
    struct result results[MAX_RESULTS];
    int found = 0, direct = 0;
    uint32_t vecaddr = 0, begin = 0, end = 0, cap = 0;
    int nonnull = 0;
    char path[64];
    struct sigaction sa;

    memset(results, 0, sizeof(results));
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_alarm;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGALRM, &sa, NULL);
    alarm(DISCOVERY_TIMEOUT_SEC);
    deadline_ms = mono_ms() + (DISCOVERY_TIMEOUT_SEC - 1) * 1000u;

    if (pid <= 0) { fprintf(stderr, "pluglist: pid invalido\n"); return 2; }
    snprintf(path, sizeof(path), "/proc/%d/mem", pid);
    memfd = open(path, O_RDONLY);
    if (memfd < 0) {
        if (diag) fprintf(stderr, "pluglist: abrir %s: %s\n", path, strerror(errno));
        return 1;
    }
    if (load_maps(pid) != 0) {
        if (diag) fprintf(stderr, "pluglist: nao consegui ler /proc/%d/maps\n", pid);
        close(memfd);
        return 1;
    }

    if (diag) {
        int i, rw = 0;
        for (i = 0; i < nregions; i++)
            if (regions[i].readable && regions[i].writable &&
                regions[i].start <= 0xffffffffULL) rw++;
        fprintf(stderr, "diag: regions=%d rw_scan=%d timeout=%ds\n",
                nregions, rw, DISCOVERY_TIMEOUT_SEC);
    }

    /* 1) endereco explicito (compatibilidade/diagnostico), sempre validado */
    if (have_explicit) {
        int n = try_vector(explicit_addr, results, MAX_RESULTS, &found, &begin, &end, &cap, &nonnull);
        if (diag)
            fprintf(stderr, "diag: explicit vec=0x%08x valid=%d count=%d\n",
                    explicit_addr, n, (n ? found : 0));
        if (n > 0) {
            vecaddr = explicit_addr; found = n; goto done;
        }
        if (diag) fprintf(stderr, "diag: explicit vec invalido; tentando descoberta dinamica\n");
    }

    /* 2) endereco fixo antigo 15.0.4: 0x41d1b188+0x40 */
    {
        uint32_t old = 0x41d1b1c8u;
        int n = try_vector(old, results, MAX_RESULTS, &found, &begin, &end, &cap, &nonnull);
        if (diag) fprintf(stderr, "diag: legacy vec=0x%08x valid=%d\n", old, n);
        if (n > 0) { vecaddr = old; found = n; goto done; }
    }

    /* 3) libUILib base + offset relativo antigo (cobre ASLR/base diferente) */
    {
        int i;
        const uint32_t rel = 0x1d1b1c8u; /* 0x41d1b1c8 - 0x41000000 */
        for (i = 0; i < nregions; i++) {
            if (!strstr(regions[i].name, "libUILib")) continue;
            if (regions[i].start > 0xffffffffULL) continue;
            {
                uint64_t base = regions[i].start - regions[i].offset;
                uint64_t cand = base + rel;
                if (cand < 0x1000 || cand > 0xfffffffcu) continue;
                int n = try_vector((uint32_t)cand, results, MAX_RESULTS, &found,
                                   &begin, &end, &cap, &nonnull);
                if (diag)
                    fprintf(stderr, "diag: libUILib base=0x%08llx cand=0x%08llx valid=%d\n",
                            (unsigned long long)base, (unsigned long long)cand, n);
                if (n > 0) { vecaddr = (uint32_t)cand; found = n; goto done; }
            }
        }
    }

    /* 4) varredura de mappings rw procurando o vetor de Plugin validado */
    if (time_up()) { if (diag) fprintf(stderr, "diag: timeout antes da varredura\n"); }
    else {
        int n = scan_vectors(results, MAX_RESULTS, &vecaddr, &begin, &end, &cap);
        if (n > 0) {
            found = n;
            nonnull = n;
            if (diag) fprintf(stderr, "diag: scan vec=0x%08x valid=%d scanned=%llu cands=%llu\n",
                          vecaddr, n, (unsigned long long)dbg_scanned,
                          (unsigned long long)dbg_cands);
            goto done;
        }
        if (diag) fprintf(stderr, "diag: varredura de vetor sem candidato (scanned=%llu cands=%llu rdfail=%llu)\n",
                          (unsigned long long)dbg_scanned, (unsigned long long)dbg_cands,
                          (unsigned long long)dbg_rdfail);
    }

    /* 5) fallback: procura objetos PluginAttributes diretamente */
    if (!time_up()) {
        int n = scan_attrs_direct(results, MAX_RESULTS);
        if (n > 0) {
            direct = 1;
            found = n;
            if (diag) fprintf(stderr, "diag: attr scan direct valid=%d\n", n);
            goto done;
        }
        if (diag) fprintf(stderr, "diag: varredura direta de attrs sem candidato\n");
    }

done:
    alarm(0);
    close(memfd);
    memfd = -1;
    if (!found || timed_out) {
        if (diag || !timed_out)
            fprintf(stderr, "pluglist: nenhum PluginAttributes valido encontrado (timeout=%d)\n",
                    (int)timed_out);
        return timed_out ? 124 : 2;
    }
    print_results(results, found, !direct, vecaddr, begin, end, cap, nonnull, direct);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(stderr); return 2; }
    if (!strcmp(argv[1], "-h") || !strcmp(argv[1], "--help")) { usage(stdout); return 0; }
    if (!strcmp(argv[1], "--diag")) {
        int pid, have = 0;
        uint32_t addr = 0;
        char *endp = NULL;
        if (argc < 3) { usage(stderr); return 2; }
        pid = atoi(argv[2]);
        if (argc >= 4) {
            unsigned long v = strtoul(argv[3], &endp, 0);
            if (endp && *endp == 0 && v <= 0xffffffffUL) { addr = (uint32_t)v; have = 1; }
        }
        return run_process_mode(pid, have, addr, 1);
    }
    if (!strcmp(argv[1], "--attrs-list")) {
        if (argc < 3) { usage(stderr); return 2; }
        return cmd_attrs_list(argv[2]);
    }
    if (!strcmp(argv[1], "--attrs-get")) {
        if (argc < 4) { usage(stderr); return 2; }
        return cmd_attrs_get(argv[2], argv[3]);
    }
    if (!strcmp(argv[1], "--attrs-field")) {
        if (argc < 5) { usage(stderr); return 2; }
        return cmd_attrs_field(argv[2], argv[3], argv[4]);
    }
    if (!strcmp(argv[1], "--attrs-split")) {
        if (argc < 4) { usage(stderr); return 2; }
        return cmd_attrs_split(argv[2], argv[3]);
    }
    if (!strcmp(argv[1], "--attrs-diag")) {
        if (argc < 3) { usage(stderr); return 2; }
        return cmd_attrs_diag(argv[2]);
    }
    if (argv[1][0] == '-') { usage(stderr); return 2; }
    {
        int pid = atoi(argv[1]);
        int have = 0;
        uint32_t addr = 0;
        char *endp = NULL;
        if (argc >= 3) {
            unsigned long v = strtoul(argv[2], &endp, 0);
            if (endp && *endp == 0 && v <= 0xffffffffUL) { addr = (uint32_t)v; have = 1; }
        }
        return run_process_mode(pid, have, addr, 0);
    }
    return 0;
}
