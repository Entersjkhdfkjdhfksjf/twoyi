#include <stdint.h>
#include <stddef.h>
#include <elf.h>
#include <linux/auxvec.h>
#include <asm/unistd.h>
#include <asm/fcntl.h>
#include <linux/mman.h>

#ifndef MAP_PRIVATE
#define MAP_PRIVATE   0x02
#endif
#ifndef MAP_FIXED
#define MAP_FIXED     0x10
#endif
#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS 0x20
#endif

#define TWOYI_PRCTL_GET_PLAN    0x54570001UL
#define TWOYI_PRCTL_LOADER_DONE 0x54570002UL
#define AT_FDCWD (-100)
#define PAGE_SIZE 4096UL
#define PAGE_DOWN(x) ((x) & ~(PAGE_SIZE - 1))
#define PAGE_UP(x)   (((x) + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1))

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

static struct TwoyiExecPlan g_plan;

static inline long sys1(long nr, long a0) {
    register long x0 __asm__("x0") = a0;
    register long x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory", "cc");
    return x0;
}

static inline long sys3(long nr, long a0, long a1, long a2) {
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory", "cc");
    return x0;
}

static inline long sys4(long nr, long a0, long a1, long a2, long a3) {
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory", "cc");
    return x0;
}

static inline long sys5(long nr, long a0, long a1, long a2, long a3, long a4) {
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8) : "memory", "cc");
    return x0;
}

static inline long sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    register long x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8) : "memory", "cc");
    return x0;
}

static void fail(int code) {
    sys1(__NR_exit_group, code);
    __builtin_unreachable();
}

static void xmemset(void *dst, int c, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) p[i] = (uint8_t)c;
}

static int read_exact(int fd, void *buf, size_t len, uint64_t off) {
    if (sys3(__NR_lseek, fd, (long)off, 0 /* SEEK_SET */) < 0) return -1;
    size_t done = 0;
    while (done < len) {
        long r = sys3(__NR_read, fd, (long)((uint8_t *)buf + done), (long)(len - done));
        if (r <= 0) return -1;
        done += (size_t)r;
    }
    return 0;
}

static int prot_from_pflags(uint32_t pf) {
    int prot = 0;
    if (pf & PF_R) prot |= PROT_READ;
    if (pf & PF_W) prot |= PROT_WRITE;
    if (pf & PF_X) prot |= PROT_EXEC;
    return prot;
}

static void load_elf_image(
    const char *path,
    uint64_t fixed_bias,
    uint64_t *out_base,
    uint64_t *out_entry,
    uint64_t *out_phdr,
    uint16_t *out_phnum,
    uint16_t *out_phent
) {
    long fd = sys4(__NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) fail(90);

    Elf64_Ehdr ehdr;
    if (read_exact((int)fd, &ehdr, sizeof(ehdr), 0) < 0) fail(91);
    if (ehdr.e_ident[0] != 0x7f || ehdr.e_ident[1] != 'E' ||
        ehdr.e_ident[2] != 'L'  || ehdr.e_ident[3] != 'F') fail(92);
    if (ehdr.e_phnum > 32 || ehdr.e_phentsize != sizeof(Elf64_Phdr)) fail(93);

    Elf64_Phdr phdrs[32];
    if (read_exact((int)fd, phdrs, ehdr.e_phnum * sizeof(Elf64_Phdr), ehdr.e_phoff) < 0) fail(94);

    uint64_t min_vaddr = ~0ULL;
    uint64_t max_vaddr = 0;
    for (int i = 0; i < ehdr.e_phnum; i++) {
        if (phdrs[i].p_type != PT_LOAD) continue;
        uint64_t start = PAGE_DOWN(phdrs[i].p_vaddr);
        uint64_t end   = PAGE_UP(phdrs[i].p_vaddr + phdrs[i].p_memsz);
        if (start < min_vaddr) min_vaddr = start;
        if (end   > max_vaddr) max_vaddr = end;
    }
    if (min_vaddr >= max_vaddr) fail(95);

    uint64_t bias = 0;
    if (ehdr.e_type == ET_DYN) {
        if (fixed_bias != 0) {
            long r = sys6(__NR_mmap, (long)fixed_bias, (long)(max_vaddr - min_vaddr),
                          PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (r < 0 && (uint64_t)r > (uint64_t)-4096LL) fail(96);
            bias = fixed_bias - min_vaddr;
        } else {
            long r = sys6(__NR_mmap, 0, (long)(max_vaddr - min_vaddr),
                          PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (r < 0 && (uint64_t)r > (uint64_t)-4096LL) fail(96);
            bias = (uint64_t)r - min_vaddr;
        }
    } else {
        long r = sys6(__NR_mmap, (long)min_vaddr, (long)(max_vaddr - min_vaddr),
                      PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (r < 0 && (uint64_t)r > (uint64_t)-4096LL) fail(97);
        bias = 0;
    }

    uint64_t phdr_addr = 0;
    for (int i = 0; i < ehdr.e_phnum; i++) {
        if (phdrs[i].p_type == PT_PHDR) {
            phdr_addr = bias + phdrs[i].p_vaddr;
            continue;
        }
        if (phdrs[i].p_type != PT_LOAD) continue;

        uint64_t seg_start = PAGE_DOWN(phdrs[i].p_vaddr);
        uint64_t seg_file_end = phdrs[i].p_vaddr + phdrs[i].p_filesz;
        uint64_t seg_mem_end  = phdrs[i].p_vaddr + phdrs[i].p_memsz;
        uint64_t page_off = phdrs[i].p_vaddr - seg_start;
        uint64_t file_off = phdrs[i].p_offset - page_off;
        uint64_t map_len  = PAGE_UP(seg_mem_end) - seg_start;

        int prot = prot_from_pflags(phdrs[i].p_flags);
        uint64_t map_file_len = PAGE_UP(seg_file_end) - seg_start;
        if (map_file_len > 0) {
            int init_prot = (phdrs[i].p_memsz > phdrs[i].p_filesz && (prot & PROT_WRITE))
                            ? prot : (prot | PROT_WRITE);
            long mr = sys6(__NR_mmap, (long)(bias + seg_start), (long)map_file_len,
                           init_prot, MAP_PRIVATE | MAP_FIXED, fd, (long)file_off);
            if (mr < 0 && (uint64_t)mr > (uint64_t)-4096LL) fail(98);

            /* Zero trailing bytes between p_filesz and end of last file page if bss follows */
            uint64_t tail_end = PAGE_UP(seg_file_end);
            if (seg_mem_end > seg_file_end && tail_end > seg_file_end) {
                size_t zlen = (size_t)(((seg_mem_end < tail_end) ? seg_mem_end : tail_end) - seg_file_end);
                xmemset((void *)(bias + seg_file_end), 0, zlen);
            }
            if (init_prot != prot) {
                sys3(__NR_mprotect, (long)(bias + seg_start), (long)map_file_len, prot);
            }
        }
        uint64_t anon_start = PAGE_UP(seg_file_end);
        if (map_len > (anon_start - seg_start)) {
            uint64_t anon_len = PAGE_UP(seg_mem_end) - anon_start;
            long mr = sys6(__NR_mmap, (long)(bias + anon_start), (long)anon_len,
                           prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (mr < 0 && (uint64_t)mr > (uint64_t)-4096LL) fail(99);
        }

        if (phdr_addr == 0 && ehdr.e_phoff >= phdrs[i].p_offset &&
            ehdr.e_phoff < phdrs[i].p_offset + phdrs[i].p_filesz) {
            phdr_addr = bias + phdrs[i].p_vaddr + (ehdr.e_phoff - phdrs[i].p_offset);
        }
    }

    sys1(__NR_close, fd);
    *out_base  = bias + min_vaddr;
    *out_entry = bias + ehdr.e_entry;
    *out_phdr  = phdr_addr;
    *out_phnum = ehdr.e_phnum;
    *out_phent = ehdr.e_phentsize;
}

void loader_main(uint64_t *orig_sp) {
    g_plan.magic = 0x54574550ULL;
    if (sys5(__NR_prctl, TWOYI_PRCTL_GET_PLAN, (long)&g_plan, (long)orig_sp, 0, 0) != 0) {
        fail(88);
    }

    uint64_t exec_base = 0, exec_entry = 0, exec_phdr = 0;
    uint16_t exec_phnum = 0, exec_phent = 0;
    /* Place ET_DYN main executable safely at 0x5555500000 when PIE */
    load_elf_image(g_plan.host_elf, 0x5555500000ULL, &exec_base, &exec_entry,
                   &exec_phdr, &exec_phnum, &exec_phent);

    uint64_t interp_base = 0, interp_entry = 0, iphdr = 0;
    uint16_t iphnum = 0, iphent = 0;
    if (g_plan.host_interp[0] != '\0') {
        load_elf_image(g_plan.host_interp, 0, &interp_base, &interp_entry,
                       &iphdr, &iphnum, &iphent);
    }

    /* Walk initial stack to find auxv: [argc, argv..., NULL, envp..., NULL, auxv...] */
    uint64_t *new_sp = orig_sp;
    if (g_plan.is_shebang) {
        uint64_t argc = orig_sp[0];
        uint64_t extra = (g_plan.shebang_arg[0] != '\0') ? 2ULL : 1ULL;
        uint64_t shift = (extra + (argc == 0 ? 1ULL : 0ULL) + 1ULL) & ~1ULL;
        new_sp = orig_sp - shift;

        uint64_t idx = 0;
        new_sp[idx++] = (argc > 0 ? argc - 1ULL : 0ULL) + 1ULL + extra;
        new_sp[idx++] = (uint64_t)g_plan.shebang_interp;
        if (extra == 2ULL) {
            new_sp[idx++] = (uint64_t)g_plan.shebang_arg;
        }
        new_sp[idx++] = (uint64_t)g_plan.shebang_script;

        uint64_t *src = (argc > 0) ? (orig_sp + 2) : (orig_sp + 1);
        /* Copy remaining argv[1..] + NULL */
        while (*src != 0) {
            new_sp[idx++] = *src++;
        }
        new_sp[idx++] = 0;
        src++; /* skip NULL after argv */
        /* Copy envp... + NULL */
        while (*src != 0) {
            new_sp[idx++] = *src++;
        }
        new_sp[idx++] = 0;
        src++; /* skip NULL after envp */
        /* Copy auxv pairs until AT_NULL */
        while (src[0] != AT_NULL) {
            new_sp[idx++] = src[0];
            new_sp[idx++] = src[1];
            src += 2;
        }
        new_sp[idx++] = AT_NULL;
        new_sp[idx++] = 0;
    }

    uint64_t argc = new_sp[0];
    uint64_t *p = new_sp + 1 + argc + 1;
    while (*p != 0) p++;
    p++; /* now points to Elf64_auxv_t array */

    Elf64_auxv_t *aux = (Elf64_auxv_t *)p;
    for (; aux->a_type != AT_NULL; aux++) {
        switch (aux->a_type) {
            case AT_PHDR:   aux->a_un.a_val = exec_phdr; break;
            case AT_PHENT:  aux->a_un.a_val = exec_phent; break;
            case AT_PHNUM:  aux->a_un.a_val = exec_phnum; break;
            case AT_ENTRY:  aux->a_un.a_val = exec_entry; break;
            case AT_BASE:   aux->a_un.a_val = interp_base; break;
            case AT_UID:
            case AT_EUID:
            case AT_GID:
            case AT_EGID:
            case AT_SECURE: aux->a_un.a_val = 0; break;
            case AT_EXECFN:
                if (g_plan.virtual_execfn[0] != '\0') {
                    aux->a_un.a_val = (uint64_t)g_plan.virtual_execfn;
                }
                break;
            default: break;
        }
    }

    uint64_t final_entry = interp_entry ? interp_entry : exec_entry;
    sys5(__NR_prctl, TWOYI_PRCTL_LOADER_DONE, (long)new_sp, (long)final_entry, 0, 0);

    __asm__ volatile(
        "mov sp, %0\n"
        "mov x0, xzr\n"
        "mov x1, xzr\n"
        "mov x2, xzr\n"
        "br %1\n"
        :: "r"(new_sp), "r"(final_entry)
        : "x0", "x1", "x2", "memory"
    );
    __builtin_unreachable();
}

__attribute__((naked)) void _start(void) {
    __asm__ volatile(
        "mov x0, sp\n"
        "and sp, x0, #-16\n"
        "b loader_main\n"
    );
}
