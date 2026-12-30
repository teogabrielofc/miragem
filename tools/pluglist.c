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
#define MAX_ATTR_SCAN_BYTES (512u * 1024u * 1024u)
#define DISCOVERY_TIMEOUT_SEC 12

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

/* Layout 15.3.4: PluginAttributes tem std::string ID em attr+0x18 (SSO:
 * ptr=attr+0x20, len em +0x1c, bytes em +0x20) e o storage de atributos via
 * attr+0x38 -> P -> D. A assinatura do std::string SSO e forte o bastante
 * para achar os attrs sem depender do vetor de Plugin (que mudou de +0xfc
 * para +0x144 e nao e mais necessario para o apps.sh). */
static int valid_install_dir(const char *s, size_t len) {
    size_t i;
    if (len < 1 || len >= 16) return 0;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '+' || c == '/' || c == '=' || c == '.' || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

static int validate_attr1534(uint32_t attr, char *id_out, size_t idcap) {
    unsigned char hdr[0xb0];
    unsigned char db[0xa0];
    uint32_t sptr, slen, isptr, ilen, P, D;
    char id[64], idir[32];
    if ((attr & 3) != 0) return 0;
    if (!in_region(attr, sizeof(hdr))) return 0;
    if (rd_mem(attr, hdr, sizeof(hdr)) != 0) return 0;
    /* +0x00: std::string install_dir (SSO) */
    sptr = rd32(hdr + 0x00);
    slen = rd32(hdr + 0x04);
    if (slen < 1 || slen >= 16 || sptr != attr + 8u) return 0;
    memcpy(idir, hdr + 8, slen); idir[slen] = 0;
    if (!valid_install_dir(idir, slen)) return 0;
    /* +0x18: std::string ID (SSO) */
    isptr = rd32(hdr + 0x18);
    ilen = rd32(hdr + 0x1c);
    if (ilen < 2 || ilen >= 16) return 0;
    if (isptr != attr + 0x20u) return 0;
    memcpy(id, hdr + 0x20, ilen);
    id[ilen] = 0;
    if (!valid_id(id, ilen)) return 0;
    /* +0x38 -> P; [P] = D (campos nativos decodificados) */
    P = rd32(hdr + 0x38);
    if (P < 0x1000 || (P & 3) != 0 || !in_region(P, 8)) return 0;
    if (rd32_mem(P, &D) != 0) return 0;
    if (D < 0x1000 || (D & 3) != 0 || !in_region(D, sizeof(db))) return 0;
    if (rd_mem(D, db, sizeof(db)) != 0) return 0;
    /* D+0x80: std::string install_path (SSO ou heap); D+0x98 flag, D+0x9c/0x9d signed_dev */
    {
        uint32_t ip_ptr = rd32(db + 0x80), ip_len = rd32(db + 0x84);
        if (ip_len > 512) return 0;
        if (ip_ptr == D + 0x88u) {
            if (ip_len >= 16) return 0;
        } else {
            if (ip_ptr < 0x1000 || !in_region(ip_ptr, (uint64_t)ip_len + 1)) return 0;
        }
        if (db[0x9c] > 1 || db[0x9d] > 1) return 0;
        if (db[0x0c] > 1) return 0;
    }
    /* D+0x2c: std::string channel_size (SSO) */
    {
        uint32_t cs_ptr = rd32(db + 0x2c), cs_len = rd32(db + 0x30);
        if (cs_len > 32) return 0;
        if (cs_ptr == D + 0x34u) { /* SSO ok */ }
        else if (cs_ptr < 0x1000 || !in_region(cs_ptr, (uint64_t)cs_len + 1)) return 0;
    }
    if (id_out && idcap) {
        if (ilen >= idcap) return 0;
        memcpy(id_out, id, ilen + 1);
    }
    return 1;
}

static int scan_attrs1534(struct result *out, int maxout) {
    uint64_t scanned = 0;
    int count = 0;
    int pass, i, k;
    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < nregions; i++) {
            uint64_t rstart = regions[i].start, rend = regions[i].end;
            uint32_t pos;
            int is_heap = strstr(regions[i].name, "[heap]") != NULL;
            int is_app = strstr(regions[i].name, "Application") != NULL;
            int is_lib = strstr(regions[i].name, "libUILib") != NULL;
            int primary = is_heap || is_app || is_lib;
            if (!regions[i].readable || !regions[i].writable) continue;
            if (rstart > 0xffffffffULL) continue;
            if (rend > 0x100000000ULL) rend = 0x100000000ULL;
            if (rend <= rstart) continue;
            if (strstr(regions[i].name, "[vvar]") || strstr(regions[i].name, "[vdso]") ||
                strstr(regions[i].name, "[vsyscall]") || strncmp(regions[i].name, "/dev/", 5) == 0)
                continue;
            /* pass 0: heap/Application/libUILib rw; pass 1: demais rw (anon/libs) */
            if (pass == 0 && !primary) continue;
            if (pass == 1 && primary) continue;
            if (pass == 1 && strstr(regions[i].name, "all.attr") != NULL) continue;
            pos = (uint32_t)(rstart & ~3ULL);
            while ((uint64_t)pos < rend) {
                unsigned char buf[65536 + 0x100];
                size_t want = (size_t)(rend - (uint64_t)pos);
                size_t off, scan_end;
                if (want > 65536 + 0x100) want = 65536 + 0x100;
                if (want < 0xc0) break;
                if (scanned + want > MAX_ATTR_SCAN_BYTES) break;
                if (time_up()) return count;
                if (rd_mem(pos, buf, want) != 0) { pos += 0x1000; continue; }
                scanned += want;
                scan_end = want - 0xc0;
                for (off = 0; off <= scan_end; off += 4) {
                    uint32_t attr = pos + (uint32_t)off;
                    uint32_t sptr = rd32(buf + off + 0x18);
                    uint32_t slen = rd32(buf + off + 0x1c);
                    char id[64];
                    int dup = 0;
                    if (slen < 2 || slen >= 16) continue;
                    if (sptr != attr + 0x20u) continue;
                    if ((off & 0xfff) == 0 && time_up()) return count;
                    if (!validate_attr1534(attr, id, sizeof(id))) continue;
                    for (k = 0; k < count; k++)
                        if (!strcmp(out[k].id, id)) { dup = 1; break; }
                    if (dup) continue;
                    if (count < maxout) {
                        memset(&out[count], 0, sizeof(out[count]));
                        out[count].attr = attr;
                        strncpy(out[count].id, id, sizeof(out[count].id) - 1);
                        count++;
                    }
                }
                {
                    size_t adv = (want > 0x100) ? (want - 0x100) : 0;
                    adv &= ~3u;
                    if (adv == 0) break;
                    pos += (uint32_t)adv;
                }
            }
        }
        if (count > 0) return count;
    }
    return count;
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
/* all.attr (FlexBuffers) -> JSON attr records (formato antigo)       */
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
    if (st.st_size == 0) { close(fd); fb->data = (unsigned char *)malloc(1); return fb->data ? 0 : -1; }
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

enum {
    FB_NULL = 0, FB_INT = 1, FB_UINT = 2, FB_FLOAT = 3, FB_KEY = 4, FB_STRING = 5,
    FB_INDIRECT_INT = 6, FB_INDIRECT_UINT = 7, FB_INDIRECT_FLOAT = 8, FB_MAP = 9,
    FB_VECTOR = 10, FB_VECTOR_INT = 11, FB_VECTOR_UINT = 12, FB_VECTOR_FLOAT = 13,
    FB_VECTOR_KEY = 14, FB_VECTOR_STRING_DEPRECATED = 15, FB_VECTOR_INT2 = 16,
    FB_VECTOR_UINT2 = 17, FB_VECTOR_FLOAT2 = 18, FB_VECTOR_INT3 = 19,
    FB_VECTOR_UINT3 = 20, FB_VECTOR_FLOAT3 = 21, FB_VECTOR_INT4 = 22,
    FB_VECTOR_UINT4 = 23, FB_VECTOR_FLOAT4 = 24, FB_BLOB = 25, FB_BOOL = 26,
    FB_VECTOR_BOOL = 36
};

struct fb {
    const unsigned char *data;
    size_t len;
};

struct fbref {
    size_t pos;
    unsigned char type;
    unsigned char packed;
    unsigned char parent_width;
    unsigned char byte_width;
};

struct fbvec {
    size_t data;
    size_t size;
    size_t elem_width;
    size_t types_pos;
    size_t keys_start;
    size_t keys_width;
    int typed;
    unsigned char elem_type;
};

static int fb_width_ok(size_t w) {
    return w == 1 || w == 2 || w == 4 || w == 8;
}

static int fb_u(const unsigned char *d, size_t len, size_t pos, size_t w, uint64_t *out) {
    uint64_t v = 0;
    size_t i;
    if (!fb_width_ok(w) || pos > len || len - pos < w) return -1;
    for (i = 0; i < w; i++) v |= (uint64_t)d[pos + i] << (8u * i);
    *out = v;
    return 0;
}

static int fb_mkref(const struct fb *fb, size_t pos, unsigned pw, unsigned packed, struct fbref *r) {
    unsigned type = packed >> 2;
    unsigned bw = 1u << (packed & 3u);
    if (!fb_width_ok(pw) || type > FB_VECTOR_BOOL || bw > 8) return -1;
    if (pos > fb->len || fb->len - pos < pw) return -1;
    r->pos = pos;
    r->type = (unsigned char)type;
    r->packed = (unsigned char)packed;
    r->parent_width = (unsigned char)pw;
    r->byte_width = (unsigned char)bw;
    return 0;
}

static int fb_root(const struct fb *fb, struct fbref *r) {
    unsigned pw, packed;
    if (fb->len < 4) return -1;
    pw = fb->data[fb->len - 1];
    packed = fb->data[fb->len - 2];
    if (!fb_width_ok(pw) || fb->len < 2u + pw) return -1;
    return fb_mkref(fb, fb->len - 2u - pw, pw, packed, r);
}

static int fb_indirect(const struct fb *fb, const struct fbref *r, size_t *target) {
    uint64_t u;
    if (fb_u(fb->data, fb->len, r->pos, r->parent_width, &u) != 0) return -1;
    if (u > r->pos) return -1;
    *target = r->pos - (size_t)u;
    return 0;
}

static int fb_open_vec(const struct fb *fb, const struct fbref *r, struct fbvec *v) {
    size_t t;
    uint64_t sz;
    int type = r->type;
    memset(v, 0, sizeof(*v));
    if (fb_indirect(fb, r, &t) != 0) return -1;
    v->data = t;
    v->elem_width = r->byte_width;
    if (!fb_width_ok(v->elem_width)) return -1;
    if (type == FB_VECTOR || type == FB_MAP) {
        size_t bytes;
        if (t < v->elem_width || fb_u(fb->data, fb->len, t - v->elem_width, v->elem_width, &sz) != 0) return -1;
        if (sz > fb->len) return -1;
        v->size = (size_t)sz;
        bytes = v->size * v->elem_width;
        if (bytes > fb->len - t) return -1;
        v->types_pos = t + bytes;
        if (v->types_pos > fb->len || fb->len - v->types_pos < v->size) return -1;
        v->typed = 0;
        if (type == FB_MAP) {
            size_t need = 3u * v->elem_width;
            uint64_t kw, ku, ks;
            if (t < need) return -1;
            if (fb_u(fb->data, fb->len, t - 2u * v->elem_width, v->elem_width, &kw) != 0) return -1;
            if (fb_u(fb->data, fb->len, t - 3u * v->elem_width, v->elem_width, &ku) != 0) return -1;
            if (!fb_width_ok((size_t)kw)) return -1;
            if (ku > (uint64_t)(t - 3u * v->elem_width)) return -1;
            v->keys_width = (size_t)kw;
            v->keys_start = (t - 3u * v->elem_width) - (size_t)ku;
            if (v->keys_start < v->keys_width) return -1;
            if (fb_u(fb->data, fb->len, v->keys_start - v->keys_width, v->keys_width, &ks) != 0) return -1;
            if (ks != v->size) return -1;
            if (v->size && v->size > (fb->len - v->keys_start) / v->keys_width) return -1;
        }
        return 0;
    }
    if (type >= FB_VECTOR_INT && type <= FB_VECTOR_STRING_DEPRECATED) {
        v->typed = 1;
        v->elem_type = (unsigned char)(type - FB_VECTOR_INT + FB_INT);
        if (type == FB_VECTOR_STRING_DEPRECATED) v->elem_type = FB_KEY;
    } else if (type == FB_VECTOR_BOOL) {
        v->typed = 1;
        v->elem_type = FB_BOOL;
    } else if (type >= FB_VECTOR_INT2 && type <= FB_VECTOR_FLOAT4) {
        unsigned d = (unsigned)(type - FB_VECTOR_INT2);
        v->typed = 1;
        v->size = d / 3u + 2u;
        v->elem_type = (unsigned char)(d % 3u + FB_INT);
        if (v->size > (fb->len - t) / v->elem_width) return -1;
        return 0;
    } else {
        return -1;
    }
    if (t < v->elem_width || fb_u(fb->data, fb->len, t - v->elem_width, v->elem_width, &sz) != 0) return -1;
    if (sz > fb->len) return -1;
    v->size = (size_t)sz;
    if (v->size > (fb->len - t) / v->elem_width) return -1;
    return 0;
}

static int fb_vec_get(const struct fb *fb, const struct fbvec *v, size_t i, struct fbref *r) {
    size_t pos;
    unsigned packed;
    if (i >= v->size) return -1;
    pos = v->data + i * v->elem_width;
    if (v->typed) {
        if (v->elem_type == FB_KEY || v->elem_type == FB_STRING)
            packed = ((unsigned)v->elem_type << 2) | 0u; /* byte_width=1 (nao usado p/ KEY; strings tipadas sao raras) */
        else
            packed = ((unsigned)v->elem_type << 2) | 0u;
        return fb_mkref(fb, pos, v->elem_width, packed, r);
    }
    packed = fb->data[v->types_pos + i];
    return fb_mkref(fb, pos, v->elem_width, packed, r);
}

static int fb_map_key(const struct fb *fb, const struct fbvec *m, size_t i, struct fbref *r) {
    size_t pos;
    if (m->keys_width == 0 || i >= m->size) return -1;
    pos = m->keys_start + i * m->keys_width;
    return fb_mkref(fb, pos, m->keys_width, (FB_KEY << 2) | 0u, r);
}

static int fb_str_ref(const struct fb *fb, const struct fbref *r, const unsigned char **out, size_t *outlen) {
    size_t t;
    if (r->type == FB_KEY) {
        const unsigned char *nul;
        if (fb_indirect(fb, r, &t) != 0) return -1;
        if (t >= fb->len) return -1;
        nul = (const unsigned char *)memchr(fb->data + t, 0, fb->len - t);
        if (!nul) return -1;
        *out = fb->data + t;
        *outlen = (size_t)(nul - (fb->data + t));
        return 0;
    }
    if (r->type == FB_STRING || r->type == FB_BLOB) {
        uint64_t n;
        if (fb_indirect(fb, r, &t) != 0) return -1;
        if (t < r->byte_width) return -1;
        if (fb_u(fb->data, fb->len, t - r->byte_width, r->byte_width, &n) != 0) return -1;
        if (n > fb->len - t) return -1;
        *out = fb->data + t;
        *outlen = (size_t)n;
        return 0;
    }
    return -1;
}

/* Converte escalar/string para texto (scratch para numeros/bools). */
static int fb_val_view(const struct fb *fb, const struct fbref *r,
                       const unsigned char **out, size_t *outlen, char *scratch, size_t cap) {
    uint64_t u;
    if (r->type == FB_STRING || r->type == FB_KEY || r->type == FB_BLOB)
        return fb_str_ref(fb, r, out, outlen);
    *out = (const unsigned char *)scratch;
    *outlen = 0;
    switch (r->type) {
    case FB_NULL:
        scratch[0] = 0;
        *outlen = 0;
        return 0;
    case FB_BOOL:
        if (fb_u(fb->data, fb->len, r->pos, r->parent_width, &u) != 0) return -1;
        snprintf(scratch, cap, "%d", u ? 1 : 0);
        break;
    case FB_INT: {
        int64_t s;
        if (fb_u(fb->data, fb->len, r->pos, r->parent_width, &u) != 0) return -1;
        if (r->parent_width < 8) {
            uint64_t sign = (uint64_t)1 << (r->parent_width * 8u - 1u);
            uint64_t mask = (sign << 1) - 1u;
            if (u & sign) s = (int64_t)(u | ~mask); else s = (int64_t)(u & mask);
        } else s = (int64_t)u;
        snprintf(scratch, cap, "%lld", (long long)s);
        break;
    }
    case FB_UINT:
        if (fb_u(fb->data, fb->len, r->pos, r->parent_width, &u) != 0) return -1;
        snprintf(scratch, cap, "%llu", (unsigned long long)u);
        break;
    case FB_FLOAT: {
        float f = 0.0f;
        double d = 0.0;
        if (r->parent_width == 4) { memcpy(&f, fb->data + r->pos, 4); snprintf(scratch, cap, "%.9g", (double)f); }
        else if (r->parent_width == 8) { memcpy(&d, fb->data + r->pos, 8); snprintf(scratch, cap, "%.17g", d); }
        else return -1;
        break;
    }
    case FB_INDIRECT_INT:
    case FB_INDIRECT_UINT:
    case FB_INDIRECT_FLOAT: {
        size_t t;
        struct fbref x = *r;
        if (fb_indirect(fb, r, &t) != 0) return -1;
        x.pos = t;
        if (r->type == FB_INDIRECT_INT) x.type = FB_INT;
        else if (r->type == FB_INDIRECT_UINT) x.type = FB_UINT;
        else x.type = FB_FLOAT;
        x.parent_width = r->byte_width;
        if (!fb_width_ok(x.parent_width)) return -1;
        return fb_val_view(fb, &x, out, outlen, scratch, cap);
    }
    default:
        return -1;
    }
    *outlen = strlen(scratch);
    return 0;
}

static int fb_json_str(FILE *f, const unsigned char *s, size_t n) {
    size_t i;
    if (fputc('"', f) == EOF) return -1;
    for (i = 0; i < n; i++) {
        unsigned char c = s[i];
        switch (c) {
        case '"': if (fputs("\\\"", f) == EOF) return -1; break;
        case '\\': if (fputs("\\\\", f) == EOF) return -1; break;
        case '\b': if (fputs("\\b", f) == EOF) return -1; break;
        case '\f': if (fputs("\\f", f) == EOF) return -1; break;
        case '\n': if (fputs("\\n", f) == EOF) return -1; break;
        case '\r': if (fputs("\\r", f) == EOF) return -1; break;
        case '\t': if (fputs("\\t", f) == EOF) return -1; break;
        default:
            if (c < 0x20) { if (fprintf(f, "\\u%04x", (unsigned)c) < 0) return -1; }
            else if (fputc((int)c, f) == EOF) return -1;
        }
    }
    return fputc('"', f) == EOF ? -1 : 0;
}

struct fbwrite {
    FILE *f;
    int first;
};

static int fbw_field(struct fbwrite *w, const unsigned char *key, size_t klen,
                     const unsigned char *val, size_t vlen) {
    if (!w->first && fputc(',', w->f) == EOF) return -1;
    w->first = 0;
    if (fb_json_str(w->f, key, klen) != 0) return -1;
    if (fputc(':', w->f) == EOF) return -1;
    return fb_json_str(w->f, val, vlen);
}

static int fbw_field_cstr(struct fbwrite *w, const char *key,
                          const unsigned char *val, size_t vlen) {
    return fbw_field(w, (const unsigned char *)key, strlen(key), val, vlen);
}

static int fbw_scalar(struct fbwrite *w, const char *key, const struct fb *fb,
                      const struct fbref *r, char *scratch, size_t scap) {
    const unsigned char *p = NULL;
    size_t n = 0;
    if (fb_val_view(fb, r, &p, &n, scratch, scap) != 0) return -1;
    return fbw_field_cstr(w, key, p, n);
}

/* valida e escreve um registro plugin (id + [install_dir, [9 campos]]). */
static int fb_write_record(FILE *out, const struct fb *fb, const unsigned char *id, size_t idlen,
                           const struct fbref *valref, int *records) {
    struct fbvec outer, inner, attrs;
    struct fbref e, in, ar;
    char scratch[128];
    size_t i;
    struct fbwrite w;
    if (fb_open_vec(fb, valref, &outer) != 0 || outer.typed || outer.size < 2) return -1;
    if (fb_vec_get(fb, &outer, 1, &e) != 0) return -1;
    if (fb_open_vec(fb, &e, &inner) != 0 || inner.typed || inner.size < 9) return -1;
    if (fb_vec_get(fb, &inner, 8, &e) != 0) return -1;
    if (fb_open_vec(fb, &e, &attrs) != 0 || attrs.typed || attrs.keys_width == 0) return -1;
    w.f = out;
    w.first = 1;
    if (fputc('{', out) == EOF) return -1;
    if (fbw_field_cstr(&w, "_id", id, idlen) != 0) return -1;
    {
        static const char *names[8] = {
            "_channel_size", "_checksum", "_dev_id", "_install_path",
            "_is_signed_dev", "_location", "_pkg_path", "_sync_scope"
        };
        for (i = 0; i < 8; i++) {
            if (fb_vec_get(fb, &inner, i, &in) != 0) return -1;
            if (i == 4 && (in.type == FB_BOOL || in.type == FB_UINT || in.type == FB_INT)) {
                uint64_t b = 0;
                if (fb_u(fb->data, fb->len, in.pos, in.parent_width, &b) != 0) return -1;
                snprintf(scratch, sizeof(scratch), "%d", b ? 1 : 0);
                if (fbw_field_cstr(&w, names[i], (const unsigned char *)scratch, strlen(scratch)) != 0) return -1;
            } else {
                if (fbw_scalar(&w, names[i], fb, &in, scratch, sizeof(scratch)) != 0) return -1;
            }
        }
    }
    for (i = 0; i < attrs.size; i++) {
        struct fbref kr, vr;
        const unsigned char *kp = NULL, *vp = NULL;
        size_t kn = 0, vn = 0;
        char kbuf[300];
        if (fb_map_key(fb, &attrs, i, &kr) != 0) return -1;
        if (fb_str_ref(fb, &kr, &kp, &kn) != 0 || kn >= 250) return -1;
        if (fb_vec_get(fb, &attrs, i, &vr) != 0) return -1;
        if (fb_val_view(fb, &vr, &vp, &vn, scratch, sizeof(scratch)) != 0) return -1;
        if (kn >= 2 && kp[0] == 'm' && kp[1] == '.') {
            if (kn >= sizeof(kbuf)) return -1;
            memcpy(kbuf, kp, kn); kbuf[kn] = 0;
        } else {
            snprintf(kbuf, sizeof(kbuf), "m.%.*s", (int)kn, (const char *)kp);
        }
        if (fbw_field_cstr(&w, kbuf, vp, vn) != 0) return -1;
    }
    if (fputs("}\n", out) == EOF) return -1;
    if (records) (*records)++;
    (void)ar;
    return 0;
}

static int fb_find_value(const struct fb *fb, const char *id, struct fbref *out) {
    struct fbref root, kr, vr;
    struct fbvec m;
    size_t i, want = strlen(id);
    if (fb_root(fb, &root) != 0 || root.type != FB_MAP) return -1;
    if (fb_open_vec(fb, &root, &m) != 0) return -1;
    for (i = 0; i < m.size; i++) {
        const unsigned char *kp = NULL;
        size_t kn = 0;
        if (fb_map_key(fb, &m, i, &kr) != 0) return -1;
        if (fb_str_ref(fb, &kr, &kp, &kn) != 0) continue;
        if (kn == want && !memcmp(kp, id, want)) {
            if (fb_vec_get(fb, &m, i, &vr) != 0) return -1;
            *out = vr;
            return 0;
        }
    }
    return -1;
}

static int cmd_attrs_list(const char *path) {
    struct filebuf file;
    struct fb fb;
    struct fbref root, kr, vr;
    struct fbvec m;
    size_t i;
    int any = 0;
    if (read_file_all(path, &file) != 0) {
        fprintf(stderr, "pluglist: nao consegui ler %s\n", path);
        return 1;
    }
    fb.data = file.data; fb.len = file.len;
    if (fb_root(&fb, &root) != 0 || root.type != FB_MAP || fb_open_vec(&fb, &root, &m) != 0) {
        free(file.data);
        fprintf(stderr, "pluglist: %s nao e um FlexBuffers map valido\n", path);
        return 2;
    }
    for (i = 0; i < m.size; i++) {
        const unsigned char *kp = NULL;
        size_t kn = 0;
        if (fb_map_key(&fb, &m, i, &kr) != 0) continue;
        if (fb_str_ref(&fb, &kr, &kp, &kn) != 0 || !valid_id((const char *)kp, kn)) continue;
        if (fb_vec_get(&fb, &m, i, &vr) != 0) continue;
        printf("%.*s\n", (int)kn, (const char *)kp);
        any = 1;
    }
    free(file.data);
    return any ? 0 : 2;
}

static int cmd_attrs_get(const char *path, const char *id) {
    struct filebuf file;
    struct fb fb;
    struct fbref vr, root, kr;
    struct fbvec m;
    size_t i;
    int found = 0;
    if (read_file_all(path, &file) != 0) {
        fprintf(stderr, "pluglist: nao consegui ler %s\n", path);
        return 1;
    }
    fb.data = file.data; fb.len = file.len;
    if (fb_root(&fb, &root) != 0 || root.type != FB_MAP || fb_open_vec(&fb, &root, &m) != 0) {
        free(file.data);
        return 2;
    }
    for (i = 0; i < m.size; i++) {
        const unsigned char *kp = NULL;
        size_t kn = 0;
        if (fb_map_key(&fb, &m, i, &kr) != 0 || fb_str_ref(&fb, &kr, &kp, &kn) != 0) continue;
        if (kn != strlen(id) || memcmp(kp, id, kn)) continue;
        if (fb_vec_get(&fb, &m, i, &vr) != 0) continue;
        if (fb_write_record(stdout, &fb, kp, kn, &vr, NULL) == 0) found = 1;
        break;
    }
    free(file.data);
    return found ? 0 : 2;
}

static int cmd_attrs_field(const char *path, const char *id, const char *key) {
    struct filebuf file;
    struct fb fb;
    struct fbref vr, root, kr, in, ar, e;
    struct fbvec m, outer, inner, attrs;
    size_t i;
    int found = 0;
    char scratch[256];
    if (read_file_all(path, &file) != 0) return 1;
    fb.data = file.data; fb.len = file.len;
    if (fb_root(&fb, &root) != 0 || root.type != FB_MAP || fb_open_vec(&fb, &root, &m) != 0) {
        free(file.data);
        return 2;
    }
    for (i = 0; i < m.size && !found; i++) {
        const unsigned char *kp = NULL;
        size_t kn = 0;
        if (fb_map_key(&fb, &m, i, &kr) != 0 || fb_str_ref(&fb, &kr, &kp, &kn) != 0) continue;
        if (kn != strlen(id) || memcmp(kp, id, kn)) continue;
        if (fb_vec_get(&fb, &m, i, &vr) != 0) break;
        if (fb_open_vec(&fb, &vr, &outer) != 0 || outer.typed || outer.size < 2) break;
        if (fb_vec_get(&fb, &outer, 1, &e) != 0 || fb_open_vec(&fb, &e, &inner) != 0 || inner.typed || inner.size < 9) break;
        {
            static const char *names[8] = {
                "_channel_size", "_checksum", "_dev_id", "_install_path",
                "_is_signed_dev", "_location", "_pkg_path", "_sync_scope"
            };
            int k;
            if (!strcmp(key, "_id")) {
                printf("%.*s\n", (int)kn, (const char *)kp);
                found = 1;
                break;
            }
            for (k = 0; k < 8; k++) {
                if (strcmp(key, names[k])) continue;
                if (fb_vec_get(&fb, &inner, (size_t)k, &in) != 0) break;
                if (k == 4 && (in.type == FB_BOOL || in.type == FB_UINT || in.type == FB_INT)) {
                    uint64_t b = 0;
                    if (fb_u(fb.data, fb.len, in.pos, in.parent_width, &b) != 0) break;
                    printf("%d\n", b ? 1 : 0);
                } else {
                    const unsigned char *vp = NULL;
                    size_t vn = 0;
                    if (fb_val_view(&fb, &in, &vp, &vn, scratch, sizeof(scratch)) != 0) break;
                    printf("%.*s\n", (int)vn, (const char *)vp);
                }
                found = 1;
                break;
            }
            if (found) break;
        }
        if (fb_vec_get(&fb, &inner, 8, &e) != 0 || fb_open_vec(&fb, &e, &attrs) != 0) break;
        {
            const char *want = key;
            size_t j;
            if (!strncmp(want, "m.", 2)) want += 2;
            for (j = 0; j < attrs.size; j++) {
                const unsigned char *ap = NULL, *vp = NULL;
                size_t an = 0, vn = 0;
                if (fb_map_key(&fb, &attrs, j, &kr) != 0 || fb_str_ref(&fb, &kr, &ap, &an) != 0) continue;
                if (an != strlen(want) || memcmp(ap, want, an)) continue;
                if (fb_vec_get(&fb, &attrs, j, &ar) != 0) break;
                if (fb_val_view(&fb, &ar, &vp, &vn, scratch, sizeof(scratch)) != 0) break;
                printf("%.*s\n", (int)vn, (const char *)vp);
                found = 1;
                break;
            }
        }
        break;
    }
    free(file.data);
    return found ? 0 : 2;
}

static int cmd_attrs_split(const char *path, const char *outdir) {
    struct filebuf file;
    struct fb fb;
    struct fbref root, kr, vr;
    struct fbvec m;
    size_t i;
    int written = 0;
    DIR *d;
    struct dirent *de;
    char tmppath[PATH_MAX], dstpath[PATH_MAX];
    if (read_file_all(path, &file) != 0) {
        fprintf(stderr, "pluglist: nao consegui ler %s\n", path);
        return 1;
    }
    fb.data = file.data; fb.len = file.len;
    if (fb_root(&fb, &root) != 0 || root.type != FB_MAP || fb_open_vec(&fb, &root, &m) != 0) {
        free(file.data);
        fprintf(stderr, "pluglist: %s nao e um FlexBuffers map valido\n", path);
        return 2;
    }
    if (m.size == 0) {
        free(file.data);
        fprintf(stderr, "pluglist: nenhum registro em %s\n", path);
        return 2;
    }
    if (mkdir(outdir, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "pluglist: nao consegui criar %s\n", outdir);
        free(file.data);
        return 1;
    }
    d = opendir(outdir);
    if (!d) { free(file.data); return 1; }
    while ((de = readdir(d)) != NULL) {
        size_t l = strlen(de->d_name);
        if (l > 5 && !strcmp(de->d_name + l - 5, ".attr")) {
            snprintf(tmppath, sizeof(tmppath), "%s/%s", outdir, de->d_name);
            unlink(tmppath);
        }
    }
    closedir(d);
    for (i = 0; i < m.size; i++) {
        const unsigned char *kp = NULL;
        size_t kn = 0;
        FILE *f;
        char idbuf[130];
        if (fb_map_key(&fb, &m, i, &kr) != 0) continue;
        if (fb_str_ref(&fb, &kr, &kp, &kn) != 0) continue;
        if (!valid_id((const char *)kp, kn)) continue;
        memcpy(idbuf, kp, kn); idbuf[kn] = 0;
        if (!strcmp(idbuf, ".") || !strcmp(idbuf, "..")) continue;
        if (fb_vec_get(&fb, &m, i, &vr) != 0) continue;
        snprintf(tmppath, sizeof(tmppath), "%s/.tmp.%s.%ld", outdir, idbuf, (long)getpid());
        snprintf(dstpath, sizeof(dstpath), "%s/%s.attr", outdir, idbuf);
        f = fopen(tmppath, "wb");
        if (!f) continue;
        {
            int wrote_ok = 0;
            int recs = 0;
            /* grava primeiro em memoria? fb_write_record valida antes de escrever;
               se falhar, descarta o temporario. */
            if (fb_write_record(f, &fb, kp, kn, &vr, &recs) == 0 && recs == 1) wrote_ok = 1;
            if (fclose(f) != 0) wrote_ok = 0;
            if (!wrote_ok) { unlink(tmppath); continue; }
        }
        chmod(tmppath, 0644);
        if (rename(tmppath, dstpath) == 0) written++;
        else unlink(tmppath);
    }
    printf("attrs=%d\n", written);
    free(file.data);
    return written ? 0 : 2;
}

static int cmd_attrs_diag(const char *path) {
    struct filebuf file;
    struct fb fb;
    struct fbref root, kr, vr;
    struct fbvec m;
    size_t i;
    int records = 0;
    if (read_file_all(path, &file) != 0) {
        fprintf(stderr, "pluglist: nao consegui ler %s\n", path);
        return 1;
    }
    fb.data = file.data; fb.len = file.len;
    if (fb_root(&fb, &root) != 0 || root.type != FB_MAP || fb_open_vec(&fb, &root, &m) != 0) {
        printf("file=%s bytes=%zu format=unknown records=0\n", path, file.len);
        free(file.data);
        return 2;
    }
    printf("file=%s bytes=%zu format=flexbuffers records=%zu root_bytes=%zu\n", path, file.len, m.size, m.size);
    for (i = 0; i < m.size; i++) {
        const unsigned char *kp = NULL;
        size_t kn = 0;
        int ok = 0;
        if (fb_map_key(&fb, &m, i, &kr) != 0 || fb_str_ref(&fb, &kr, &kp, &kn) != 0) continue;
        if (!valid_id((const char *)kp, kn)) continue;
        if (fb_vec_get(&fb, &m, i, &vr) != 0) continue;
        {
            struct fbvec outer, inner;
            struct fbref e;
            if (fb_open_vec(&fb, &vr, &outer) == 0 && !outer.typed && outer.size >= 2 &&
                fb_vec_get(&fb, &outer, 1, &e) == 0 && fb_open_vec(&fb, &e, &inner) == 0 &&
                !inner.typed && inner.size >= 9) ok = 1;
        }
        if (!ok) continue;
        printf("record[%d] id=%.*s\n", records, (int)kn, (const char *)kp);
        records++;
    }
    printf("records=%d\n", records);
    free(file.data);
    return records ? 0 : 2;
}

/* ------------------------------------------------------------------ */
/* CLI                                                                 */
/* ------------------------------------------------------------------ */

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

    /* 3.5) layout 15.3.4: PluginAttributes com ID SSO em attr+0x18 */
    if (!time_up()) {
        int n = scan_attrs1534(results, MAX_RESULTS);
        if (n > 0) {
            direct = 1;
            found = n;
            if (diag) fprintf(stderr, "diag: attr scan 15.3.4 valid=%d\n", n);
            goto done;
        }
        if (diag) fprintf(stderr, "diag: varredura 15.3.4 sem candidato\n");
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
    if (!found) {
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
