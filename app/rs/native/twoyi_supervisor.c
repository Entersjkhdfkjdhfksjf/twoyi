#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/elf.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PTRACE_O_TRACESECCOMP
#define PTRACE_O_TRACESECCOMP 0x00000080
#endif
#ifndef PTRACE_EVENT_SECCOMP
#define PTRACE_EVENT_SECCOMP 7
#endif
#ifndef PTRACE_O_EXITKILL
#define PTRACE_O_EXITKILL 0x00100000
#endif
#ifndef NT_ARM_SYSTEM_CALL
#define NT_ARM_SYSTEM_CALL 0x404
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#define F_GET_SEALS 1034
#endif

#define TWOYI_PRCTL_GET_PLAN    0x54570001UL
#define TWOYI_PRCTL_LOADER_DONE 0x54570002UL

/* AArch64 syscall numbers */
#define NR_setxattr      5
#define NR_lsetxattr     6
#define NR_fsetxattr     7
#define NR_getcwd        17
#define NR_fcntl         25
#define NR_mknodat       33
#define NR_mkdirat       34
#define NR_unlinkat      35
#define NR_symlinkat     36
#define NR_linkat        37
#define NR_renameat      38
#define NR_umount2       39
#define NR_mount         40
#define NR_pivot_root    41
#define NR_statfs        43
#define NR_truncate      45
#define NR_faccessat     48
#define NR_chdir         49
#define NR_chroot        51
#define NR_fchmod        52
#define NR_fchmodat      53
#define NR_fchownat      54
#define NR_fchown        55
#define NR_openat        56
#define NR_readlinkat    78
#define NR_newfstatat    79
#define NR_fstat         80
#define NR_utimensat     88
#define NR_capget        90
#define NR_capset        91
#define NR_reboot        142
#define NR_setregid      143
#define NR_setgid        144
#define NR_setreuid      145
#define NR_setuid        146
#define NR_setresuid     147
#define NR_getresuid     148
#define NR_setresgid     149
#define NR_getresgid     150
#define NR_setfsuid      151
#define NR_setfsgid      152
#define NR_ioprio_set    30
#define NR_personality   92
#define NR_syslog        116
#define NR_sched_setparam 118
#define NR_sched_setscheduler 119
#define NR_sched_setaffinity 123
#define NR_setpriority   140
#define NR_getgroups     158
#define NR_setgroups     159
#define NR_sethostname   161
#define NR_setdomainname 162
#define NR_setrlimit     164
#define NR_prctl         167
#define NR_getuid        174
#define NR_geteuid       175
#define NR_getgid        176
#define NR_getegid       177
#define NR_bind          200
#define NR_connect       203
#define NR_execve        221
#define NR_prlimit64     261
#define NR_renameat2     276
#define NR_seccomp       277
#define NR_memfd_create  279
#define NR_execveat      281
#define NR_statx         291
#define NR_openat2       437
#define NR_faccessat2    439

struct arm64_regs {
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
};

struct TwoyiExecPlan {
    uint64_t magic;
    uint64_t is_shebang;
    char host_elf[512];
    char host_interp[512];
    char virtual_execfn[512];
    char shebang_interp[256];
    char shebang_arg[256];
    char shebang_script[512];
};

enum exit_action {
    EXIT_NONE = 0,
    EXIT_FIX_GETCWD,
    EXIT_FIX_READLINK,
    EXIT_UNLINK_MEMFD_PATH,
    EXIT_SPOOF_STAT,
    EXIT_IGNORE_EPERM,
};

struct task_state {
    pid_t pid;
    bool alive;
    bool in_exec_loader;
    bool expect_syscall_exit;
    enum exit_action exit_act;
    uint64_t exit_arg0;
    uint64_t exit_arg1;
    char memfd_unlink_path[PATH_MAX];
    struct TwoyiExecPlan pending_plan;
    bool has_pending_plan;
    char vexe[512];
    uint32_t uid, euid, suid, fsuid;
    uint32_t gid, egid, sgid, fsgid;
};

#define MAX_TASKS 1024
static struct task_state g_tasks[MAX_TASKS];
static char g_rootfs[PATH_MAX];
static size_t g_rootfs_len;
static char g_loader_path[PATH_MAX];
static bool g_verbose = false;
static unsigned long g_memfd_seq = 0;

static void vlog(const char *fmt, ...) {
    if (!g_verbose) return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

static struct task_state *get_task(pid_t pid) {
    for (int i = 0; i < MAX_TASKS; i++) {
        if (g_tasks[i].alive && g_tasks[i].pid == pid) return &g_tasks[i];
    }
    return NULL;
}

static struct task_state *alloc_task(pid_t pid, const struct task_state *parent) {
    for (int i = 0; i < MAX_TASKS; i++) {
        if (!g_tasks[i].alive) {
            memset(&g_tasks[i], 0, sizeof(g_tasks[i]));
            if (parent) {
                g_tasks[i] = *parent;
            }
            g_tasks[i].pid = pid;
            g_tasks[i].alive = true;
            g_tasks[i].expect_syscall_exit = false;
            g_tasks[i].exit_act = EXIT_NONE;
            if (!parent) {
                strcpy(g_tasks[i].vexe, "/");
            }
            return &g_tasks[i];
        }
    }
    return NULL;
}

static void free_task(pid_t pid) {
    struct task_state *t = get_task(pid);
    if (t) t->alive = false;
}

static int read_mem(pid_t pid, uint64_t addr, void *buf, size_t len) {
    struct iovec loc = { buf, len };
    struct iovec rem = { (void *)(uintptr_t)addr, len };
    ssize_t n = process_vm_readv(pid, &loc, 1, &rem, 1, 0);
    return (n == (ssize_t)len) ? 0 : -1;
}

static int write_mem(pid_t pid, uint64_t addr, const void *buf, size_t len) {
    struct iovec loc = { (void *)buf, len };
    struct iovec rem = { (void *)(uintptr_t)addr, len };
    ssize_t n = process_vm_writev(pid, &loc, 1, &rem, 1, 0);
    return (n == (ssize_t)len) ? 0 : -1;
}

static int read_cstr(pid_t pid, uint64_t addr, char *out, size_t maxlen) {
    if (!addr || maxlen == 0) return -1;
    size_t pos = 0;
    while (pos < maxlen) {
        size_t chunk = maxlen - pos;
        if (chunk > 256) chunk = 256;
        /* Avoid crossing a page boundary blindly if possible */
        size_t to_page = 4096 - (size_t)((addr + pos) & 4095);
        if (chunk > to_page) chunk = to_page;
        struct iovec loc = { out + pos, chunk };
        struct iovec rem = { (void *)(uintptr_t)(addr + pos), chunk };
        ssize_t n = process_vm_readv(pid, &loc, 1, &rem, 1, 0);
        if (n <= 0) {
            if (pos > 0) { out[maxlen - 1] = '\0'; break; }
            return -1;
        }
        void *nul = memchr(out + pos, '\0', (size_t)n);
        if (nul) return 0;
        pos += (size_t)n;
    }
    out[maxlen - 1] = '\0';
    return -ENAMETOOLONG;
}

static int get_regs(pid_t pid, struct arm64_regs *r) {
    struct iovec iov = { r, sizeof(*r) };
    return ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &iov);
}

static int set_regs(pid_t pid, const struct arm64_regs *r) {
    struct iovec iov = { (void *)r, sizeof(*r) };
    return ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &iov);
}

static int get_syscall_nr(pid_t pid) {
    int nr = -1;
    struct iovec iov = { &nr, sizeof(nr) };
    if (ptrace(PTRACE_GETREGSET, pid, NT_ARM_SYSTEM_CALL, &iov) < 0) return -1;
    return nr;
}

static int set_syscall_nr(pid_t pid, int nr) {
    struct iovec iov = { &nr, sizeof(nr) };
    return ptrace(PTRACE_SETREGSET, pid, NT_ARM_SYSTEM_CALL, &iov);
}

/* Scratch buffer below tracee SP for rewritten paths */
static uint64_t scratch_addr(const struct arm64_regs *r, int slot) {
    return (r->sp & ~15ULL) - 4096ULL * (uint64_t)(slot + 1);
}

static int write_scratch_str(pid_t pid, struct arm64_regs *r, int slot, const char *s, uint64_t *out_addr) {
    size_t len = strlen(s) + 1;
    if (len > 4000) return -1;
    uint64_t addr = scratch_addr(r, slot);
    if (write_mem(pid, addr, s, len) < 0) return -1;
    *out_addr = addr;
    return 0;
}

static void host_to_virtual(const char *host, char *virt, size_t vlen) {
    if (strncmp(host, g_rootfs, g_rootfs_len) == 0 &&
        (host[g_rootfs_len] == '/' || host[g_rootfs_len] == '\0')) {
        const char *sub = host + g_rootfs_len;
        if (sub[0] == '\0') {
            snprintf(virt, vlen, "/");
        } else {
            snprintf(virt, vlen, "%s", sub);
        }
    } else {
        snprintf(virt, vlen, "%s", host);
    }
}

static int get_dirfd_vpath(pid_t pid, int dirfd, char *vpath, size_t vlen) {
    char proc_p[64], hpath[PATH_MAX];
    if (dirfd == AT_FDCWD) {
        snprintf(proc_p, sizeof(proc_p), "/proc/%d/cwd", pid);
    } else {
        snprintf(proc_p, sizeof(proc_p), "/proc/%d/fd/%d", pid, dirfd);
    }
    ssize_t n = readlink(proc_p, hpath, sizeof(hpath) - 1);
    if (n < 0) return -1;
    hpath[n] = '\0';
    host_to_virtual(hpath, vpath, vlen);
    return 0;
}

/* Normalize virtual path + resolve container symlinks safely within g_rootfs. */
static bool is_passthrough_host_dev(const char *vpath) {
    const char *devs[] = {
        "/dev/null", "/dev/zero", "/dev/urandom", "/dev/random", "/dev/full",
        "/dev/ashmem", "/dev/ptmx"
    };
    for (size_t i = 0; i < sizeof(devs) / sizeof(devs[0]); i++) {
        if (strcmp(vpath, devs[i]) == 0) return true;
    }
    if (strncmp(vpath, "/dev/pts/", 9) == 0 || strcmp(vpath, "/dev/pts") == 0) return true;
    return false;
}

static bool is_passthrough_proc_sys(const char *vpath) {
    if (strcmp(vpath, "/proc/cmdline") == 0 || strcmp(vpath, "/proc/bootconfig") == 0) {
        return false;
    }
    if (strcmp(vpath, "/proc") == 0 || strncmp(vpath, "/proc/", 6) == 0) return true;
    if (strcmp(vpath, "/sys") == 0 || strncmp(vpath, "/sys/", 5) == 0) {
        if (strncmp(vpath, "/sys/fs/selinux", 15) == 0) return false;
        return true;
    }
    return false;
}

/* Resolve vpath inside g_rootfs, expanding symlinks (both absolute and relative) inside container. */
static int translate_path(pid_t pid, int dirfd, const char *raw_path, bool follow_last,
                          char *host_out, size_t host_sz, char *virt_out, size_t virt_sz) {
    char work[PATH_MAX];
    if (raw_path[0] == '/') {
        snprintf(work, sizeof(work), "%s", raw_path);
    } else {
        char base[PATH_MAX];
        if (get_dirfd_vpath(pid, dirfd, base, sizeof(base)) < 0) {
            snprintf(base, sizeof(base), "/");
        }
        if (strcmp(base, "/") == 0) {
            snprintf(work, sizeof(work), "/%s", raw_path);
        } else {
            snprintf(work, sizeof(work), "%s/%s", base, raw_path);
        }
    }

    /* Fast normalization + iterative symlink expansion */
    char cur[PATH_MAX];
    snprintf(cur, sizeof(cur), "%s", work);

    char resolved_v[PATH_MAX] = "/";
    int hops = 0;
    const char *p = cur;

    while (*p) {
        while (*p == '/') p++;
        if (*p == '\0') break;
        const char *slash = strchr(p, '/');
        size_t clen = slash ? (size_t)(slash - p) : strlen(p);
        bool is_last = (slash == NULL) || (slash[strspn(slash, "/")] == '\0');

        char comp[NAME_MAX + 1];
        if (clen >= sizeof(comp)) return -ENAMETOOLONG;
        memcpy(comp, p, clen);
        comp[clen] = '\0';
        p = slash ? slash : (p + clen);

        if (strcmp(comp, ".") == 0) continue;
        if (strcmp(comp, "..") == 0) {
            char *ls = strrchr(resolved_v, '/');
            if (ls && ls != resolved_v) {
                *ls = '\0';
            } else {
                strcpy(resolved_v, "/");
            }
            continue;
        }

        size_t rlen = strlen(resolved_v);
        if (rlen + 1 + clen + 1 >= sizeof(resolved_v)) return -ENAMETOOLONG;
        if (rlen > 1) {
            resolved_v[rlen] = '/';
            memcpy(resolved_v + rlen + 1, comp, clen + 1);
        } else {
            memcpy(resolved_v + 1, comp, clen + 1);
        }

        if (!is_last || follow_last) {
            if (is_passthrough_host_dev(resolved_v) || is_passthrough_proc_sys(resolved_v)) {
                continue;
            }
            char candidate_host[PATH_MAX];
            snprintf(candidate_host, sizeof(candidate_host), "%s%s", g_rootfs, resolved_v);
            char target[PATH_MAX];
            ssize_t ln = readlink(candidate_host, target, sizeof(target) - 1);
            if (ln >= 0) {
                target[ln] = '\0';
                if (++hops > 40) return -ELOOP;
                char rest[PATH_MAX];
                snprintf(rest, sizeof(rest), "%s", p);
                if (target[0] == '/') {
                    snprintf(cur, sizeof(cur), "%s%s", target, rest);
                    strcpy(resolved_v, "/");
                } else {
                    char *ls = strrchr(resolved_v, '/');
                    if (ls && ls != resolved_v) *ls = '\0';
                    else strcpy(resolved_v, "/");
                    char tmp[PATH_MAX];
                    if (strcmp(resolved_v, "/") == 0) {
                        snprintf(tmp, sizeof(tmp), "/%s%s", target, rest);
                    } else {
                        snprintf(tmp, sizeof(tmp), "%s/%s%s", resolved_v, target, rest);
                    }
                    snprintf(cur, sizeof(cur), "%s", tmp);
                    strcpy(resolved_v, "/");
                }
                p = cur;
            }
        }
    }

    if (virt_out && virt_sz > 0) snprintf(virt_out, virt_sz, "%s", resolved_v);

    /* Block SELinuxfs and bootconfig so init falls back cleanly to /proc/cmdline + non-SELinux path */
    if (strncmp(resolved_v, "/sys/fs/selinux", 15) == 0 ||
        strcmp(resolved_v, "/proc/bootconfig") == 0) {
        return -ENOENT;
    }
    if (strcmp(resolved_v, "/proc/cmdline") == 0) {
        snprintf(host_out, host_sz, "%s/dev/.cmdline", g_rootfs);
        return 0;
    }

    /* Special device virtual mappings */
    if (is_passthrough_host_dev(resolved_v) || is_passthrough_proc_sys(resolved_v)) {
        snprintf(host_out, host_sz, "%s", resolved_v);
        return 0;
    }
    if (strcmp(resolved_v, "/dev/kmsg") == 0 || strcmp(resolved_v, "/dev/kmsg_debug") == 0) {
        snprintf(host_out, host_sz, "%s/dev/kmsg", g_rootfs);
        return 0;
    }
    if (strcmp(resolved_v, "/dev/console") == 0 || strcmp(resolved_v, "/dev/tty") == 0) {
        snprintf(host_out, host_sz, "/dev/null");
        return 0;
    }

    if (strcmp(resolved_v, "/") == 0) {
        snprintf(host_out, host_sz, "%s", g_rootfs);
    } else {
        snprintf(host_out, host_sz, "%s%s", g_rootfs, resolved_v);
    }
    return 0;
}

static int prepare_exec_plan(pid_t pid, const char *vpath_in, int dirfd, struct TwoyiExecPlan *plan, char *out_vexe, size_t out_vexe_sz) {
    memset(plan, 0, sizeof(*plan));
    plan->magic = 0x54574550ULL;

    char hpath[PATH_MAX], vpath[PATH_MAX];
    if (translate_path(pid, dirfd, vpath_in, true, hpath, sizeof(hpath), vpath, sizeof(vpath)) < 0) {
        return -ENOENT;
    }

    int fd = open(hpath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;

    uint8_t head[512];
    ssize_t hrd = pread(fd, head, sizeof(head) - 1, 0);
    if (hrd >= 2 && head[0] == '#' && head[1] == '!') {
        head[hrd] = '\0';
        char *nl = strpbrk((char *)head, "\r\n");
        if (nl) *nl = '\0';
        char *p = (char *)head + 2;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0') {
            close(fd);
            return -ENOEXEC;
        }
        char *interp_start = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        char *optarg = NULL;
        if (*p) {
            *p++ = '\0';
            while (*p == ' ' || *p == '\t') p++;
            if (*p) {
                /* Trim trailing whitespace from optional shebang argument */
                char *end = p + strlen(p);
                while (end > p && (end[-1] == ' ' || end[-1] == '\t')) *--end = '\0';
                optarg = p;
            }
        }
        close(fd);

        snprintf(plan->shebang_interp, sizeof(plan->shebang_interp), "%s", interp_start);
        if (optarg) {
            snprintf(plan->shebang_arg, sizeof(plan->shebang_arg), "%s", optarg);
        }
        snprintf(plan->shebang_script, sizeof(plan->shebang_script), "%s", vpath);
        plan->is_shebang = 1;

        if (translate_path(pid, AT_FDCWD, interp_start, true, hpath, sizeof(hpath), vpath, sizeof(vpath)) < 0) {
            return -ENOENT;
        }
        fd = open(hpath, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return -errno;
    }

    Elf64_Ehdr eh;
    ssize_t rd = pread(fd, &eh, sizeof(eh), 0);
    if (rd < (ssize_t)sizeof(eh)) {
        close(fd);
        return -ENOEXEC;
    }
    if (eh.e_ident[0] != 0x7f || eh.e_ident[1] != 'E' || eh.e_ident[2] != 'L' || eh.e_ident[3] != 'F') {
        close(fd);
        return -ENOEXEC;
    }

    char interp_v[PATH_MAX] = "";
    if (eh.e_phnum <= 32 && eh.e_phentsize == sizeof(Elf64_Phdr)) {
        Elf64_Phdr phs[32];
        if (pread(fd, phs, eh.e_phnum * sizeof(Elf64_Phdr), eh.e_phoff) == (ssize_t)(eh.e_phnum * sizeof(Elf64_Phdr))) {
            for (int i = 0; i < eh.e_phnum; i++) {
                if (phs[i].p_type == PT_INTERP && phs[i].p_filesz > 0 && phs[i].p_filesz < sizeof(interp_v)) {
                    if (pread(fd, interp_v, phs[i].p_filesz, phs[i].p_offset) > 0) {
                        interp_v[phs[i].p_filesz - 1] = '\0';
                    }
                    break;
                }
            }
        }
    }
    close(fd);

    snprintf(plan->host_elf, sizeof(plan->host_elf), "%s", hpath);
    snprintf(plan->virtual_execfn, sizeof(plan->virtual_execfn), "%s", vpath);
    snprintf(out_vexe, out_vexe_sz, "%s", vpath);

    if (interp_v[0] != '\0') {
        char ih[PATH_MAX], iv[PATH_MAX];
        if (translate_path(pid, AT_FDCWD, interp_v, true, ih, sizeof(ih), iv, sizeof(iv)) < 0) {
            return -ENOENT;
        }
        snprintf(plan->host_interp, sizeof(plan->host_interp), "%s", ih);
    }
    vlog("[exec] v=%s -> h=%s interp=%s shebang=%llu\n",
         vpath, plan->host_elf, plan->host_interp, (unsigned long long)plan->is_shebang);
    return 0;
}

static void skip_syscall_with_ret(pid_t pid, struct arm64_regs *r, int64_t ret) {
    set_syscall_nr(pid, -1);
    r->regs[0] = (uint64_t)ret;
    set_regs(pid, r);
}

static int rewrite_path_arg(pid_t pid, struct arm64_regs *r, int arg_idx, int dirfd, bool follow_last, int slot) {
    char vraw[PATH_MAX];
    if (read_cstr(pid, r->regs[arg_idx], vraw, sizeof(vraw)) < 0) return -EFAULT;
    /* Already translated? Avoid double-prefixing if anything passes host path */
    if (strncmp(vraw, g_rootfs, g_rootfs_len) == 0 && (vraw[g_rootfs_len] == '/' || vraw[g_rootfs_len] == '\0')) {
        return 0;
    }
    char hpath[PATH_MAX], vnorm[PATH_MAX];
    int rc = translate_path(pid, dirfd, vraw, follow_last, hpath, sizeof(hpath), vnorm, sizeof(vnorm));
    if (rc < 0) return rc;
    uint64_t naddr = 0;
    if (write_scratch_str(pid, r, slot, hpath, &naddr) < 0) return -EFAULT;
    r->regs[arg_idx] = naddr;
    vlog("  [path] pid=%d %s -> %s\n", pid, vraw, hpath);
    return 0;
}

static bool emulate_cred_or_nop(struct task_state *t, struct arm64_regs *r, int nr, int64_t *out_ret) {
    pid_t pid = t->pid;
    switch (nr) {
        case NR_getuid:  *out_ret = t->uid;  return true;
        case NR_geteuid: *out_ret = t->euid; return true;
        case NR_getgid:  *out_ret = t->gid;  return true;
        case NR_getegid: *out_ret = t->egid; return true;
        case NR_getresuid: {
            uint32_t u = t->uid, e = t->euid, s = t->suid;
            if (r->regs[0]) write_mem(pid, r->regs[0], &u, 4);
            if (r->regs[1]) write_mem(pid, r->regs[1], &e, 4);
            if (r->regs[2]) write_mem(pid, r->regs[2], &s, 4);
            *out_ret = 0;
            return true;
        }
        case NR_getresgid: {
            uint32_t g = t->gid, e = t->egid, s = t->sgid;
            if (r->regs[0]) write_mem(pid, r->regs[0], &g, 4);
            if (r->regs[1]) write_mem(pid, r->regs[1], &e, 4);
            if (r->regs[2]) write_mem(pid, r->regs[2], &s, 4);
            *out_ret = 0;
            return true;
        }
        case NR_setuid:
            t->uid = t->euid = t->suid = t->fsuid = (uint32_t)r->regs[0];
            *out_ret = 0;
            return true;
        case NR_setgid:
            t->gid = t->egid = t->sgid = t->fsgid = (uint32_t)r->regs[0];
            *out_ret = 0;
            return true;
        case NR_setreuid:
            if ((int32_t)r->regs[0] != -1) t->uid = (uint32_t)r->regs[0];
            if ((int32_t)r->regs[1] != -1) t->euid = t->fsuid = (uint32_t)r->regs[1];
            *out_ret = 0;
            return true;
        case NR_setregid:
            if ((int32_t)r->regs[0] != -1) t->gid = (uint32_t)r->regs[0];
            if ((int32_t)r->regs[1] != -1) t->egid = t->fsgid = (uint32_t)r->regs[1];
            *out_ret = 0;
            return true;
        case NR_setresuid:
            if ((int32_t)r->regs[0] != -1) t->uid = (uint32_t)r->regs[0];
            if ((int32_t)r->regs[1] != -1) t->euid = t->fsuid = (uint32_t)r->regs[1];
            if ((int32_t)r->regs[2] != -1) t->suid = (uint32_t)r->regs[2];
            *out_ret = 0;
            return true;
        case NR_setresgid:
            if ((int32_t)r->regs[0] != -1) t->gid = (uint32_t)r->regs[0];
            if ((int32_t)r->regs[1] != -1) t->egid = t->fsgid = (uint32_t)r->regs[1];
            if ((int32_t)r->regs[2] != -1) t->sgid = (uint32_t)r->regs[2];
            *out_ret = 0;
            return true;
        case NR_setfsuid: {
            uint32_t prev = t->fsuid;
            t->fsuid = (uint32_t)r->regs[0];
            *out_ret = prev;
            return true;
        }
        case NR_setfsgid: {
            uint32_t prev = t->fsgid;
            t->fsgid = (uint32_t)r->regs[0];
            *out_ret = prev;
            return true;
        }
        case NR_setgroups:
        case NR_getgroups:
        case NR_capget:
        case NR_capset:
        case NR_mount:
        case NR_umount2:
        case NR_sethostname:
        case NR_setdomainname:
        case NR_fchownat:
        case NR_pivot_root:
        case NR_setxattr:
        case NR_lsetxattr:
        case NR_fsetxattr:
        case NR_ioprio_set:
        case NR_fchown:
        case NR_personality:
        case NR_syslog:
        case NR_sched_setparam:
        case NR_sched_setscheduler:
        case NR_sched_setaffinity:
        case NR_setpriority:
        case 163: /* setrlimit alt */
        case NR_setrlimit:
        case 224: /* swapon */
        case 225: /* swapoff */
        case 274: /* sched_setattr */
        case NR_seccomp:
            *out_ret = 0;
            return true;
        default:
            return false;
    }
}

static void handle_seccomp_stop(struct task_state *t) {
    pid_t pid = t->pid;
    struct arm64_regs r;
    if (get_regs(pid, &r) < 0) return;
    int nr = get_syscall_nr(pid);

    /* Allow guest_loader itself direct access while loading ELF segments */
    if (t->in_exec_loader) {
        if (nr == NR_prctl && r.regs[0] == TWOYI_PRCTL_LOADER_DONE) {
            t->in_exec_loader = false;
            skip_syscall_with_ret(pid, &r, 0);
            vlog("[loader done] pid=%d sp=0x%llx entry=0x%llx\n",
                 pid, (unsigned long long)r.regs[1], (unsigned long long)r.regs[2]);
        }
        return;
    }

    if (nr == NR_prctl && r.regs[0] == TWOYI_PRCTL_GET_PLAN) {
        if (t->has_pending_plan) {
            uint64_t plan_ptr = r.regs[1];
            uint64_t orig_sp = r.regs[2];
            write_mem(pid, plan_ptr, &t->pending_plan, sizeof(t->pending_plan));
            (void)orig_sp;
            t->has_pending_plan = false;
            t->in_exec_loader = true;
            skip_syscall_with_ret(pid, &r, 0);
        } else {
            skip_syscall_with_ret(pid, &r, -EINVAL);
        }
        return;
    }

    int64_t emu_ret = 0;
    if (emulate_cred_or_nop(t, &r, nr, &emu_ret)) {
        skip_syscall_with_ret(pid, &r, emu_ret);
        return;
    }

    switch (nr) {
        case NR_prctl: {
            unsigned long opt = (unsigned long)r.regs[0];
            if (opt == 24 /* PR_CAPBSET_DROP */ ||
                opt == 8  /* PR_SET_KEEPCAPS */ ||
                opt == 28 /* PR_SET_SECUREBITS */ ||
                opt == 38 /* PR_SET_NO_NEW_PRIVS */ ||
                opt == 47 /* PR_CAP_AMBIENT */ ||
                opt == 22 /* PR_SET_SECCOMP */) {
                skip_syscall_with_ret(pid, &r, 0);
                return;
            }
            if (opt == 23 /* PR_CAPBSET_READ */ ||
                opt == 7  /* PR_GET_KEEPCAPS */) {
                skip_syscall_with_ret(pid, &r, 1);
                return;
            }
            return;
        }

        case NR_prlimit64:
            if (r.regs[2] != 0) {
                t->expect_syscall_exit = true;
                t->exit_act = EXIT_IGNORE_EPERM;
            }
            return;

        case NR_chroot: {
            /* Emulate chroot by rewriting to chdir(translated_target) */
            if (rewrite_path_arg(pid, &r, 0, AT_FDCWD, true, 0) < 0) {
                skip_syscall_with_ret(pid, &r, -ENOENT);
                return;
            }
            set_syscall_nr(pid, NR_chdir);
            set_regs(pid, &r);
            return;
        }

        case NR_mknodat: {
            /* Create empty regular placeholder file if S_IFCHR/BLK/FIFO for /dev nodes */
            char vraw[PATH_MAX], hpath[PATH_MAX];
            if (read_cstr(pid, r.regs[1], vraw, sizeof(vraw)) < 0 ||
                translate_path(pid, (int)r.regs[0], vraw, false, hpath, sizeof(hpath), NULL, 0) < 0) {
                skip_syscall_with_ret(pid, &r, 0);
                return;
            }
            int fd = open(hpath, O_CREAT | O_WRONLY, 0666);
            if (fd >= 0) close(fd);
            skip_syscall_with_ret(pid, &r, 0);
            return;
        }

        case NR_memfd_create: {
            int mflags = (int)r.regs[1];
            snprintf(t->memfd_unlink_path, sizeof(t->memfd_unlink_path),
                     "%s/dev/shm/.mfd_%d_%lu", g_rootfs, pid, ++g_memfd_seq);
            uint64_t naddr = 0;
            if (write_scratch_str(pid, &r, 0, t->memfd_unlink_path, &naddr) < 0) {
                skip_syscall_with_ret(pid, &r, -EFAULT);
                return;
            }
            set_syscall_nr(pid, NR_openat);
            r.regs[0] = (uint64_t)(int64_t)AT_FDCWD;
            r.regs[1] = naddr;
            r.regs[2] = O_RDWR | O_CREAT | O_EXCL | ((mflags & 1 /* MFD_CLOEXEC */) ? O_CLOEXEC : 0);
            r.regs[3] = 0600;
            set_regs(pid, &r);
            t->expect_syscall_exit = true;
            t->exit_act = EXIT_UNLINK_MEMFD_PATH;
            return;
        }

        case NR_fcntl:
            if (r.regs[1] == F_ADD_SEALS || r.regs[1] == F_GET_SEALS) {
                skip_syscall_with_ret(pid, &r, (r.regs[1] == F_GET_SEALS) ? 7 : 0);
            }
            return;

        case NR_fchmod:
            r.regs[1] |= 0600;
            set_regs(pid, &r);
            return;

        case NR_openat:
        case NR_openat2:
        case NR_faccessat:
        case NR_faccessat2:
        case NR_newfstatat:
        case NR_statx:
        case NR_mkdirat:
        case NR_unlinkat:
        case NR_fchmodat:
        case NR_utimensat: {
            int dirfd = (int)r.regs[0];
            bool follow = true;
            bool dirty = false;
            if ((nr == NR_newfstatat && ((int)r.regs[3] & AT_SYMLINK_NOFOLLOW)) ||
                (nr == NR_unlinkat) || (nr == NR_mkdirat)) {
                follow = false;
            }
            if (nr == NR_openat && (r.regs[2] & O_CREAT)) {
                r.regs[3] |= 0600;
                dirty = true;
            } else if (nr == NR_mkdirat) {
                r.regs[2] |= 0700;
                dirty = true;
            } else if (nr == NR_fchmodat) {
                r.regs[2] |= 0600;
                dirty = true;
            }
            /* Hide /sys/fs/selinux */
            char vraw[PATH_MAX], hpath[PATH_MAX], vnorm[PATH_MAX];
            if (read_cstr(pid, r.regs[1], vraw, sizeof(vraw)) < 0) {
                skip_syscall_with_ret(pid, &r, -EFAULT);
                return;
            }
            if (vraw[0] != '\0' && strncmp(vraw, g_rootfs, g_rootfs_len) != 0) {
                if (translate_path(pid, dirfd, vraw, follow, hpath, sizeof(hpath), vnorm, sizeof(vnorm)) < 0) {
                    skip_syscall_with_ret(pid, &r, -ENOENT);
                    return;
                }
                if (strncmp(vnorm, "/sys/fs/selinux", 15) == 0) {
                    skip_syscall_with_ret(pid, &r, -ENOENT);
                    return;
                }
                uint64_t naddr = 0;
                if (write_scratch_str(pid, &r, 0, hpath, &naddr) < 0) {
                    skip_syscall_with_ret(pid, &r, -EFAULT);
                    return;
                }
                r.regs[1] = naddr;
                dirty = true;
                if (g_verbose && strncmp(vnorm, "/dev/__properties__", 17) != 0) {
                    fprintf(stderr, "  [fs nr=%d] pid=%d %s -> %s\n", nr, pid, vnorm, hpath);
                }
            }
            if (dirty) {
                set_regs(pid, &r);
            }
            if (nr == NR_newfstatat) {
                t->expect_syscall_exit = true;
                t->exit_act = EXIT_SPOOF_STAT;
                t->exit_arg0 = r.regs[2];
            }
            return;
        }

        case NR_fstat:
            t->expect_syscall_exit = true;
            t->exit_act = EXIT_SPOOF_STAT;
            t->exit_arg0 = r.regs[1];
            return;

        case NR_readlinkat: {
            char vraw[PATH_MAX], hpath[PATH_MAX], vnorm[PATH_MAX];
            if (read_cstr(pid, r.regs[1], vraw, sizeof(vraw)) < 0) return;
            translate_path(pid, (int)r.regs[0], vraw, false, hpath, sizeof(hpath), vnorm, sizeof(vnorm));
            const char *vexe_match = NULL;
            if (strcmp(vnorm, "/proc/self/exe") == 0 || strcmp(vnorm, "/proc/thread-self/exe") == 0) {
                vexe_match = t->vexe;
            } else if (strncmp(vnorm, "/proc/", 6) == 0) {
                char *endp = NULL;
                unsigned long tpid = strtoul(vnorm + 6, &endp, 10);
                if (endp && endp > vnorm + 6 && strcmp(endp, "/exe") == 0) {
                    struct task_state *tt = get_task((pid_t)tpid);
                    if (tt && tt->vexe[0]) vexe_match = tt->vexe;
                }
            }
            if (vexe_match) {
                size_t elen = strlen(vexe_match);
                size_t cp = (elen < r.regs[3]) ? elen : (size_t)r.regs[3];
                if (cp > 0) write_mem(pid, r.regs[2], vexe_match, cp);
                skip_syscall_with_ret(pid, &r, (int64_t)cp);
                return;
            }
            t->expect_syscall_exit = true;
            t->exit_act = EXIT_FIX_READLINK;
            t->exit_arg0 = r.regs[2];
            t->exit_arg1 = r.regs[3];
            uint64_t naddr = 0;
            if (strncmp(vraw, g_rootfs, g_rootfs_len) != 0 &&
                write_scratch_str(pid, &r, 0, hpath, &naddr) == 0) {
                r.regs[1] = naddr;
                set_regs(pid, &r);
            }
            return;
        }

        case NR_chdir:
        case NR_statfs:
        case NR_truncate: {
            int rc = rewrite_path_arg(pid, &r, 0, AT_FDCWD, true, 0);
            if (rc < 0) { skip_syscall_with_ret(pid, &r, rc); return; }
            set_regs(pid, &r);
            return;
        }

        case NR_symlinkat: {
            /* oldpath (regs[0]) kept verbatim as symlink target; newpath (regs[1]=newdirfd, regs[2]) translated */
            int rc = rewrite_path_arg(pid, &r, 2, (int)r.regs[1], false, 0);
            if (rc < 0) { skip_syscall_with_ret(pid, &r, rc); return; }
            set_regs(pid, &r);
            return;
        }

        case NR_linkat:
        case NR_renameat:
        case NR_renameat2: {
            int rc1 = rewrite_path_arg(pid, &r, 1, (int)r.regs[0], false, 0);
            int rc2 = rewrite_path_arg(pid, &r, 3, (int)r.regs[2], false, 1);
            if (rc1 < 0 || rc2 < 0) { skip_syscall_with_ret(pid, &r, -ENOENT); return; }
            set_regs(pid, &r);
            return;
        }

        case NR_getcwd:
            t->expect_syscall_exit = true;
            t->exit_act = EXIT_FIX_GETCWD;
            t->exit_arg0 = r.regs[0];
            t->exit_arg1 = r.regs[1];
            return;

        case NR_bind:
        case NR_connect: {
            socklen_t slen = (socklen_t)r.regs[2];
            if (slen >= 3 && slen <= sizeof(struct sockaddr_un)) {
                struct sockaddr_un sa;
                memset(&sa, 0, sizeof(sa));
                if (read_mem(pid, r.regs[1], &sa, slen) == 0 &&
                    sa.sun_family == AF_UNIX && sa.sun_path[0] != '\0') {
                    char sp[PATH_MAX], hp[PATH_MAX], vnorm[PATH_MAX];
                    size_t plen = strnlen(sa.sun_path, slen - offsetof(struct sockaddr_un, sun_path));
                    if (plen < sizeof(sp)) {
                        memcpy(sp, sa.sun_path, plen);
                        sp[plen] = '\0';
                        if (strncmp(sp, g_rootfs, g_rootfs_len) != 0 &&
                            translate_path(pid, AT_FDCWD, sp, false, hp, sizeof(hp), vnorm, sizeof(vnorm)) == 0) {
                            char use_path[PATH_MAX];
                            if (strlen(hp) < sizeof(sa.sun_path)) {
                                snprintf(use_path, sizeof(use_path), "%s", hp);
                            } else {
                                /* Build relative path from tracee cwd so sun_path stays < 108B */
                                char vcwd[PATH_MAX];
                                if (get_dirfd_vpath(pid, AT_FDCWD, vcwd, sizeof(vcwd)) < 0 || vcwd[0] != '/') {
                                    snprintf(vcwd, sizeof(vcwd), "/");
                                }
                                size_t pos = 0;
                                if (strcmp(vcwd, "/") != 0) {
                                    for (const char *q = vcwd; *q && pos + 4 < sizeof(use_path); q++) {
                                        if (*q == '/') {
                                            memcpy(use_path + pos, "../", 3);
                                            pos += 3;
                                        }
                                    }
                                }
                                snprintf(use_path + pos, sizeof(use_path) - pos, "%s",
                                         (vnorm[0] == '/') ? (vnorm + 1) : vnorm);
                            }
                            if (strlen(use_path) < sizeof(sa.sun_path)) {
                                struct sockaddr_un nsa = sa;
                                memset(nsa.sun_path, 0, sizeof(nsa.sun_path));
                                strcpy(nsa.sun_path, use_path);
                                uint64_t addr = scratch_addr(&r, 0);
                                socklen_t nlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(use_path) + 1);
                                write_mem(pid, addr, &nsa, nlen);
                                r.regs[1] = addr;
                                r.regs[2] = nlen;
                                set_regs(pid, &r);
                            }
                        }
                    }
                }
            }
            return;
        }

        case NR_execve:
        case NR_execveat: {
            int dirfd = (nr == NR_execveat) ? (int)r.regs[0] : AT_FDCWD;
            uint64_t path_ptr = (nr == NR_execveat) ? r.regs[1] : r.regs[0];
            char vraw[PATH_MAX];
            if (read_cstr(pid, path_ptr, vraw, sizeof(vraw)) < 0) {
                skip_syscall_with_ret(pid, &r, -EFAULT);
                return;
            }
            struct TwoyiExecPlan plan;
            char new_vexe[512];
            int rc = prepare_exec_plan(pid, vraw, dirfd, &plan, new_vexe, sizeof(new_vexe));
            if (rc < 0) {
                skip_syscall_with_ret(pid, &r, rc);
                return;
            }
            t->pending_plan = plan;
            t->has_pending_plan = true;
            snprintf(t->vexe, sizeof(t->vexe), "%s", new_vexe);

            uint64_t laddr = 0;
            if (write_scratch_str(pid, &r, 0, g_loader_path, &laddr) < 0) {
                skip_syscall_with_ret(pid, &r, -EFAULT);
                return;
            }
            if (nr == NR_execveat) {
                /* Convert execveat -> execve so AT_EMPTY_PATH / flags don't interfere */
                set_syscall_nr(pid, NR_execve);
                r.regs[0] = laddr;
                r.regs[1] = r.regs[2];
                r.regs[2] = r.regs[3];
            } else {
                r.regs[0] = laddr;
            }
            set_regs(pid, &r);
            return;
        }

        default:
            return;
    }
}

static void handle_syscall_exit(struct task_state *t) {
    pid_t pid = t->pid;
    enum exit_action act = t->exit_act;
    t->expect_syscall_exit = false;
    t->exit_act = EXIT_NONE;

    struct arm64_regs r;
    if (get_regs(pid, &r) < 0) return;
    int64_t rv = (int64_t)r.regs[0];

    switch (act) {
        case EXIT_UNLINK_MEMFD_PATH:
            unlink(t->memfd_unlink_path);
            break;
        case EXIT_FIX_GETCWD:
            if (rv > 0 && t->exit_arg0) {
                char buf[PATH_MAX], v[PATH_MAX];
                size_t len = (size_t)rv;
                if (len < sizeof(buf) && read_mem(pid, t->exit_arg0, buf, len) == 0) {
                    buf[len - 1] = '\0';
                    host_to_virtual(buf, v, sizeof(v));
                    size_t nlen = strlen(v) + 1;
                    if (nlen <= t->exit_arg1) {
                        write_mem(pid, t->exit_arg0, v, nlen);
                        r.regs[0] = nlen;
                        set_regs(pid, &r);
                    }
                }
            }
            break;
        case EXIT_FIX_READLINK:
            if (rv > 0 && t->exit_arg0 && t->exit_arg1 > 0) {
                char buf[PATH_MAX], v[PATH_MAX];
                size_t len = (size_t)rv;
                if (len < sizeof(buf) && read_mem(pid, t->exit_arg0, buf, len) == 0) {
                    buf[len] = '\0';
                    host_to_virtual(buf, v, sizeof(v));
                    if (strcmp(buf, v) != 0) {
                        size_t nlen = strlen(v);
                        if (nlen > t->exit_arg1) nlen = (size_t)t->exit_arg1;
                        if (write_mem(pid, t->exit_arg0, v, nlen) == 0) {
                            r.regs[0] = (uint64_t)nlen;
                            set_regs(pid, &r);
                        }
                    }
                }
            }
            break;
        case EXIT_IGNORE_EPERM:
            if (rv == -EPERM) {
                r.regs[0] = 0;
                set_regs(pid, &r);
            }
            break;
        case EXIT_SPOOF_STAT:
            if (rv == 0 && t->exit_arg0) {
                struct stat st;
                if (read_mem(pid, t->exit_arg0, &st, sizeof(st)) == 0) {
                    st.st_uid = 0;
                    st.st_gid = 0;
                    write_mem(pid, t->exit_arg0, &st, sizeof(st));
                }
            }
            break;
        default:
            break;
    }
}

static int install_seccomp_trace(void) {
    static const int traced_nrs[] = {
        NR_setxattr, NR_lsetxattr, NR_fsetxattr,
        NR_getcwd, NR_fcntl, NR_mknodat, NR_mkdirat, NR_unlinkat, NR_symlinkat, NR_linkat,
        NR_renameat, NR_umount2, NR_mount, NR_pivot_root, NR_statfs, NR_truncate,
        NR_faccessat, NR_chdir, NR_chroot, NR_fchmod, NR_fchmodat, NR_fchownat,
        NR_fchown, NR_openat,
        NR_readlinkat, NR_newfstatat, NR_fstat, NR_utimensat, NR_capget, NR_capset,
        NR_syslog, NR_ioprio_set, NR_personality,
        NR_sched_setparam, NR_sched_setscheduler, NR_sched_setaffinity,
        NR_setpriority, NR_reboot,
        NR_setregid, NR_setgid, NR_setreuid, NR_setuid, NR_setresuid,
        NR_getresuid, NR_setresgid, NR_getresgid, NR_setfsuid, NR_setfsgid,
        NR_getgroups, NR_setgroups, NR_sethostname, NR_setdomainname,
        NR_setrlimit, NR_prctl, NR_prlimit64, NR_seccomp,
        NR_getuid, NR_geteuid, NR_getgid, NR_getegid, NR_bind, NR_connect,
        NR_execve, NR_renameat2, NR_memfd_create, NR_execveat, NR_statx,
        NR_openat2, NR_faccessat2
    };
    const size_t n_nr = sizeof(traced_nrs) / sizeof(traced_nrs[0]);
    struct sock_filter filter[4 + (sizeof(traced_nrs) / sizeof(traced_nrs[0])) + 2];
    size_t k = 0;
    /* Verify AUDIT_ARCH_AARCH64 */
    filter[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    filter[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0);
    filter[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    filter[k++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    for (size_t i = 0; i < n_nr; i++) {
        size_t rem_to_trace = (n_nr - 1 - i) + 1; /* jump straight to RET_TRACE at end? No: jt=jump over remaining checks+allow */
        filter[k++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)traced_nrs[i], (uint8_t)rem_to_trace, 0);
    }
    filter[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    filter[k++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE);

    struct sock_fprog prog = { .len = (unsigned short)k, .filter = filter };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) return -1;
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) < 0) return -1;
    return 0;
}

static volatile sig_atomic_t g_stop_requested = 0;

static void on_stop_signal(int sig) {
    (void)sig;
    g_stop_requested = 1;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    setvbuf(stderr, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);

    int timeout_secs = 0;
    int ai = 1;
    while (ai < argc) {
        if (strcmp(argv[ai], "-v") == 0) {
            g_verbose = true;
            ai++;
        } else if (strcmp(argv[ai], "-t") == 0 && ai + 1 < argc) {
            timeout_secs = atoi(argv[ai + 1]);
            ai += 2;
        } else {
            break;
        }
    }
    if (argc - ai < 3) {
        fprintf(stderr, "Usage: %s [-v] [-t secs] <rootfs> <guest_loader> <guest_prog> [args...]\n", argv[0]);
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_stop_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGALRM, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    if (timeout_secs > 0) {
        alarm((unsigned int)timeout_secs);
    }

    if (!realpath(argv[ai], g_rootfs)) {
        perror("realpath rootfs");
        return 1;
    }
    g_rootfs_len = strlen(g_rootfs);
    if (!realpath(argv[ai + 1], g_loader_path)) {
        perror("realpath loader");
        return 1;
    }
    const char *guest_prog = argv[ai + 2];
    char **guest_argv = &argv[ai + 2];

    /* Ensure virtual /dev/shm, /dev/kmsg, and /dev/.cmdline exist inside rootfs */
    char pbuf[PATH_MAX];
    snprintf(pbuf, sizeof(pbuf), "%s/dev", g_rootfs);
    mkdir(pbuf, 0755);
    snprintf(pbuf, sizeof(pbuf), "%s/dev/shm", g_rootfs);
    mkdir(pbuf, 0777);
    snprintf(pbuf, sizeof(pbuf), "%s/dev/kmsg", g_rootfs);
    int kfd = open(pbuf, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0666);
    if (kfd >= 0) close(kfd);

    snprintf(pbuf, sizeof(pbuf), "%s/dev/.cmdline", g_rootfs);
    int cfd = open(pbuf, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    if (cfd >= 0) {
        const char *cmdline =
            "androidboot.init_rc=/system/etc/init/hw/init.twoyi.rc "
            "androidboot.hardware=twoyi "
            "androidboot.selinux=permissive\n";
        ssize_t unused = write(cfd, cmdline, strlen(cmdline));
        (void)unused;
        close(cfd);
    }

    pid_t child = fork();
    if (child < 0) { perror("fork"); return 1; }
    if (child == 0) {
        unsetenv("LD_PRELOAD");
        unsetenv("LD_LIBRARY_PATH");
        setenv("PATH", "/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/vendor/bin", 1);
        setenv("ANDROID_ROOT", "/system", 1);
        setenv("ANDROID_DATA", "/data", 1);
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0) _exit(120);
        kill(getpid(), SIGSTOP);
        if (chdir(g_rootfs) < 0) _exit(121);
        if (install_seccomp_trace() < 0) _exit(122);
        execve(guest_prog, guest_argv, environ);
        _exit(127);
    }

    int status;
    if (waitpid(child, &status, __WALL) < 0) { perror("waitpid"); return 1; }
    long opts = PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACESECCOMP |
                PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK |
                PTRACE_O_TRACEVFORK | PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL;
    if (ptrace(PTRACE_SETOPTIONS, child, 0, opts) < 0) {
        perror("PTRACE_SETOPTIONS");
        return 1;
    }
    alloc_task(child, NULL);
    ptrace(PTRACE_CONT, child, 0, 0);

    int main_exit = 0;
    while (!g_stop_requested) {
        pid_t wp = waitpid(-1, &status, __WALL);
        if (wp < 0) {
            if (errno == EINTR) continue;
            if (errno == ECHILD) break;
            perror("waitpid");
            break;
        }
        if (WIFEXITED(status)) {
            if (wp == child) main_exit = WEXITSTATUS(status);
            free_task(wp);
            continue;
        }
        if (WIFSIGNALED(status)) {
            if (wp == child) main_exit = 128 + WTERMSIG(status);
            free_task(wp);
            continue;
        }
        if (!WIFSTOPPED(status)) continue;

        struct task_state *t = get_task(wp);
        if (!t) t = alloc_task(wp, NULL);

        int sig = WSTOPSIG(status);
        unsigned int ev = (unsigned int)status >> 16;

        if (sig == SIGTRAP && ev == PTRACE_EVENT_SECCOMP) {
            handle_seccomp_stop(t);
            ptrace(t->expect_syscall_exit ? PTRACE_SYSCALL : PTRACE_CONT, wp, 0, 0);
        } else if (sig == (SIGTRAP | 0x80)) {
            if (t->expect_syscall_exit) {
                handle_syscall_exit(t);
            }
            ptrace(PTRACE_CONT, wp, 0, 0);
        } else if (sig == SIGTRAP && (ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK || ev == PTRACE_EVENT_CLONE)) {
            unsigned long new_pid = 0;
            ptrace(PTRACE_GETEVENTMSG, wp, 0, &new_pid);
            if (new_pid > 0 && !get_task((pid_t)new_pid)) {
                alloc_task((pid_t)new_pid, t);
            }
            ptrace(PTRACE_CONT, wp, 0, 0);
        } else if (sig == SIGTRAP && ev == PTRACE_EVENT_EXEC) {
            ptrace(PTRACE_CONT, wp, 0, 0);
        } else {
            if (sig == SIGSYS) {
                siginfo_t si;
                memset(&si, 0, sizeof(si));
                struct arm64_regs rr;
                if (ptrace(PTRACE_GETSIGINFO, wp, 0, &si) == 0 &&
                    si.si_code == 1 /* SYS_SECCOMP */ &&
                    get_regs(wp, &rr) == 0) {
                    int64_t ret = -ENOSYS;
                    bool known = emulate_cred_or_nop(t, &rr, si.si_syscall, &ret);
                    if (!known || g_verbose) {
                        fprintf(stderr, "[SIGSYS %s] pid=%d nr=%d pc=0x%llx x0=0x%llx -> %lld\n",
                                known ? "emu" : "UNHANDLED", wp, si.si_syscall,
                                (unsigned long long)rr.pc, (unsigned long long)rr.regs[0],
                                (long long)ret);
                    }
                    rr.regs[0] = (uint64_t)ret;
                    set_regs(wp, &rr);
                    ptrace(PTRACE_CONT, wp, 0, 0);
                    continue;
                }
            } else if (g_verbose && sig != SIGSTOP && sig != SIGTRAP && sig != SIGCHLD) {
                struct arm64_regs rr;
                get_regs(wp, &rr);
                fprintf(stderr, "[SIG] pid=%d sig=%d pc=0x%llx x0=0x%llx\n",
                        wp, sig, (unsigned long long)rr.pc, (unsigned long long)rr.regs[0]);
            }
            int deliver = (sig == SIGSTOP || sig == SIGTRAP) ? 0 : sig;
            ptrace(PTRACE_CONT, wp, 0, deliver);
        }
    }

    return main_exit;
}
