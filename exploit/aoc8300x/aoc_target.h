/* aoc_target.h - identificacao/gating dos alvos AOC 8300X (8308X/8309X).
 *
 * A familia 8300X usa o MESMO primitivo (/dev/system -> IOCTL_SYS_SPI_LOAD)
 * e os mesmos offsets de dados (modprobe_path/grsec_lock) nos dois builds
 * validados, mas o build/kernel/datas e o modelo mudam. Nenhum binario deve
 * escrever em offset fixo antes de casar TODOS os campos:
 *   /etc/build-info  -> AGG.34E02402A ou AGH.04E00853A
 *   /proc/version    -> 3.10.108-grsec-rt122 + data de build do kernel
 *   pcedit -q rokumodel odmmodel -> model-number + model-name do aparelho
 *                                  (ex.: 8309X / 43S5195; 8308X / 32S5195)
 *
 * Se qualquer campo faltar/diferir, a funcao falha fechado (retorna 0) e os
 * binarios abortam sem ioctl de escrita no kernel.
 */
#ifndef AOC_TARGET_H
#define AOC_TARGET_H

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
    const char *id;
    const char *model_number;  /* ECP/roDeviceInfo model-number / pcedit rokumodel */
    const char *model_name;    /* ECP model-name / pcedit odmmodel */
    const char *build;         /* prefixo de /etc/build-info (antes de _@...) */
    const char *kernel;        /* substring de /proc/version */
    const char *kernel_build;  /* data/linha do build do kernel */
    uint32_t modprobe_path;    /* char modprobe_path[] */
    uint32_t grsec_lock;       /* int grsec_lock */
} aoc_target_t;

/* Tabela unica de alvos validados (espelhada em targets/ env e json). */
static const aoc_target_t AOC_TARGETS[] = {
    {
        "aoc8309x-15.3.4.2402",
        "8309X", "43S5195",
        "AGG.34E02402A",
        "3.10.108-grsec-rt122", "Thu Jun 25 21:06:41 UTC 2026",
        0xc03f7f3cU, 0xc043d240U
    },
    {
        "aoc8308x-16.0.4.853",
        "8308X", "32S5195",
        "AGH.04E00853A",
        "3.10.108-grsec-rt122", "Sun Oct 25 05:12:40 UTC 2026",
        0xc03f7f3cU, 0xc043d240U
    },
};

static char *aoc_trim(char *s) {
    if (!s) return s;
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) s[--n] = '\0';
    return s;
}

static int aoc_read_text(const char *path, char *buf, size_t sz) {
    if (!path || !buf || sz < 2) return 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = 0;
    size_t off = 0;
    while (off + 1 < sz) {
        n = read(fd, buf + off, sz - 1 - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return 0;
        }
        if (n == 0) break;
        off += (size_t)n;
    }
    close(fd);
    buf[off] = '\0';
    char *t = aoc_trim(buf);
    if (t != buf) memmove(buf, t, strlen(t) + 1);
    return buf[0] != '\0';
}

/* Le model-number/model-name do aparelho via pcedit (funciona como uid 501 e root).
 * Saida esperada: linha 1 = rokumodel (ex. 8309X), linha 2 = odmmodel (ex. 43S5195). */
static int aoc_pcedit_models(char *mn, size_t mn_sz, char *md, size_t md_sz) {
    if (!mn || !md || mn_sz < 2 || md_sz < 2) return 0;
    int pfd[2];
    if (pipe(pfd) != 0) return 0;
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return 0;
    }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[1]);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        execl("/bin/pcedit", "pcedit", "-q", "rokumodel", "odmmodel", (char *)NULL);
        _exit(127);
    }
    close(pfd[1]);
    char out[256];
    size_t off = 0;
    for (;;) {
        if (off + 1 >= sizeof(out)) break;
        ssize_t n = read(pfd[0], out + off, sizeof(out) - 1 - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        off += (size_t)n;
    }
    close(pfd[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    out[off] = '\0';
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) return 0;

    char *line1 = out;
    char *nl = strchr(line1, '\n');
    if (!nl) return 0;
    *nl = '\0';
    char *line2 = nl + 1;
    char *nl2 = strchr(line2, '\n');
    if (nl2) *nl2 = '\0';
    line1 = aoc_trim(line1);
    line2 = aoc_trim(line2);
    if (!*line1 || !*line2) return 0;
    snprintf(mn, mn_sz, "%s", line1);
    snprintf(md, md_sz, "%s", line2);
    return 1;
}

/* Retorna 1 e preenche *out apenas quando build+kernel+modelo casam com um alvo. */
static int aoc_detect_target(aoc_target_t *out, char *why, size_t whysz) {
    char bi[256], ver[512], mn[64], md[64];
    if (why && whysz) why[0] = '\0';
    if (!aoc_read_text("/etc/build-info", bi, sizeof(bi))) {
        if (why && whysz) snprintf(why, whysz, "nao li /etc/build-info");
        return 0;
    }
    if (!aoc_read_text("/proc/version", ver, sizeof(ver))) {
        if (why && whysz) snprintf(why, whysz, "nao li /proc/version");
        return 0;
    }
    if (!aoc_pcedit_models(mn, sizeof(mn), md, sizeof(md))) {
        if (why && whysz) snprintf(why, whysz, "nao obtive modelo via pcedit (rokumodel/odmmodel)");
        return 0;
    }
    size_t nt = sizeof(AOC_TARGETS) / sizeof(AOC_TARGETS[0]);
    for (size_t i = 0; i < nt; i++) {
        const aoc_target_t *t = &AOC_TARGETS[i];
        size_t bl = strlen(t->build);
        if (strncmp(bi, t->build, bl) != 0) continue;
        if (bi[bl] && bi[bl] != '_') continue;
        if (!strstr(ver, t->kernel) || !strstr(ver, t->kernel_build)) {
            if (why && whysz) snprintf(why, whysz,
                "kernel divergente para build %.24s: esperado '%.24s' + '%.32s', lido '%.48s'",
                bi, t->kernel, t->kernel_build, ver);
            return 0;
        }
        if (strcasecmp(mn, t->model_number) != 0 || strcasecmp(md, t->model_name) != 0) {
            if (why && whysz) snprintf(why, whysz,
                "modelo divergente para build %.24s: esperado %.16s/%.16s, lido %.16s/%.16s",
                bi, t->model_number, t->model_name, mn, md);
            return 0;
        }
        if (out) *out = *t;
        return 1;
    }
    if (why && whysz) snprintf(why, whysz,
        "build nao suportada '%.24s' (modelo=%.16s/%.16s kernel='%.48s')", bi, mn, md, ver);
    return 0;
}

#endif
