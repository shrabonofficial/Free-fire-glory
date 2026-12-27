/*
 * main.c - APatch / KernelPatch Kernel Module (KPM) for Garena Free Fire
 *          "Aimbot Target Head" — kernel-level detection, offset application,
 *          target selection and aim calculation.
 *
 * WHAT THIS KPM DOES (all decisions in ring 0):
 *   1. WATCHDOG (kernel thread): waits until the game process
 *      (com.dts.freefireth / com.dts.freefiremax) is running. If the game is
 *      closed, it keeps waiting and re-checks every 1 second.
 *   2. LIBRARY DETECTION (kernel): reads /proc/<pid>/maps with filp_open() +
 *      kernel_read(), finds libil2cpp.so and extracts its ELF load base.
 *   3. OFFSET APPLICATION (kernel): every dump.cs RVA is applied as
 *      runtime_address = libil2cpp_base + RVA (see kpm_abi.h).
 *      Dump.cs VA = RVA + 0xab641000 (only valid for the dumped process).
 *   4. INJECTION (kernel): allocates 3 anonymous pages inside the game
 *      process with vm_mmap(), writes the position-independent ARM64
 *      executor (payload_bin.h) into an RX page with access_process_vm().
 *   5. AIMBOT DECISION (kernel): on the game's own main thread (via a
 *      clock_gettime syscall after-hook + PC redirection), the kernel:
 *        - runs batched IL2CPP reads through the executor,
 *        - filters dead / teammate / invisible / out-of-range enemies,
 *        - reads head world position (HeadCollider.bounds.center or
 *          HeadBoneTransform.position),
 *        - projects heads to screen, applies FOV and distance scoring,
 *        - computes Quaternion.LookRotation(direction) and slerp in pure
 *          kernel C (no libm needed),
 *        - commands SetAimRotation(local, quaternion, true).
 *
 * HONEST TECHNICAL BOUNDARY:
 *   Ring 0 cannot directly invoke IL2CPP/Unity managed functions (they run
 *   in user mode on the game's own thread with a managed TLS/IL2CPP domain).
 *   Therefore the KPM owns ALL detection and ALL aimbot logic, and uses a
 *   tiny KPM-injected ring-3 executor (payload.c -> payload.bin) only as the
 *   "hands" to call libil2cpp_base + RVA on the game's main thread.
 *   No Frida, no userspace daemon, no external injector is required.
 *
 * BUILD: see Makefile / README_BN.md.
 * LOAD (APatch):  kp -c /data/local/tmp/aimbot_head.kpm
 * CONTROL:        kp -c "aimbot_head_kpm on"  (ctl0 commands below)
 */

#include <compiler.h>
#include <kpmodule.h>
#include <kallsyms.h>
#include <kputils.h>
#include <log.h>
#include <syscall.h>
#include <hook.h>
#include <linux/sched.h>
#include <linux/mm_types.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/err.h>
#include <linux/printk.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <asm/current.h>
#include <asm/ptrace.h>
#include <uapi/asm-generic/unistd.h>
#include <uapi/asm-generic/errno.h>

#include "kpm_abi.h"
#include "payload_bin.h"

/* ======================= METADATA ======================= */
KPM_NAME("aimbot_head_kpm");
KPM_VERSION("1.0.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("dump.cs analysis");
KPM_DESCRIPTION("Free Fire head aimbot: game/libil2cpp detection, base+RVA offsets, kernel target selection and aim quaternion");

/* ======================= KERNEL CONFIG (change here) ======================= */
#define CFG_FOV_PIXELS        90.0f    /* max px from screen center; 0 = unlimited */
#define CFG_MAX_DISTANCE     120.0f    /* meters */
#define CFG_MIN_DIST           0.1f
#define CFG_MIN_HP             1
#define CFG_SMOOTH             1.0f    /* 1.0 = snap, 0.15~0.4 = smooth */
#define CFG_HEAD_Y_OFFSET      0.0f    /* meters, +up / -down */
#define CFG_USE_HEAD_COLLIDER  1       /* 1 = HeadCollider.bounds.center, 0 = HeadBoneTransform */
#define CFG_SKIP_TEAMMATES     1       /* enforced by payload IL2CPP filter */
#define CFG_SKIP_DEAD          1       /* enforced by payload IL2CPP filter */
#define CFG_SKIP_INVISIBLE     1       /* enforced by payload IL2CPP filter */
#define CFG_PREFER_CROSSHAIR   1       /* 1 = closest to crosshair, 0 = closest in world */
#define CFG_TICK_INTERVAL_NS   4000000ULL /* 4ms => max 250 aim cycles/sec */
#define CFG_WATCH_INTERVAL_MS  1000U
#define CFG_TRIGGER_NR         __NR_clock_gettime /* arm64 generic = 242 */

#define KP_PAGE_SIZE           4096UL
#define KP_PROT_READ           0x1UL
#define KP_PROT_WRITE          0x2UL
#define KP_PROT_EXEC           0x4UL
#define KP_MAP_PRIVATE         0x02UL
#define KP_MAP_ANONYMOUS       0x20UL
#define KP_FOLL_FORCE          0x10U
#define KP_FOLL_WRITE          0x01U

#define GAME_COMM_PREFIX       "com.dts.freefir" /* comm[16] truncates both FF and FF MAX */
#define GAME_PKG_HINT          "com.dts.freefire"

/* ======================= KERNEL SYMBOLS ======================= */
static struct task_struct *g_init_task;
static int (*f_access_process_vm)(struct task_struct *, unsigned long, void *, int, unsigned int);
static unsigned long (*f_vm_mmap)(struct file *, unsigned long, unsigned long,
                                  unsigned long, unsigned long, unsigned long);
static struct task_struct *(*f_kthread_create_on_node)(int (*)(void *), void *, int, const char *, ...);
static int (*f_wake_up_process)(struct task_struct *);
static int (*f_kthread_stop)(struct task_struct *);
static void (*f_msleep)(unsigned int);
static u64 (*f_ktime_get_ns)(void);

#define SYM_RESOLVE(ptr, name) do { \
    (ptr) = (typeof(ptr))resolve_sym(name); \
    if (!(ptr)) pr_warn("[aimbot_kpm] symbol %s not found\n", name); \
} while (0)

/* ======================= RUNTIME STATE ======================= */
static volatile int g_stop;
static volatile int g_enabled = 1;
static volatile int g_busy;
static volatile int g_injected;
static volatile int g_hook_installed;
static volatile int g_ready;       /* game + libil2cpp + payload ready */
static volatile int g_awaiting;    /* an op was dispatched and its ACK not consumed */

static int g_game_tgid;
static u64 g_lib_base;             /* libil2cpp.so ELF load base; ALL RVAs add to this */
static u64 g_last_tick_ns;
static u64 g_payload_addr;         /* user RX page: payload_entry() */
static u64 g_ctx_addr;             /* user RW page: kpm_ctx_t */
static u64 g_results_addr;         /* user RW page: kpm_candidate_t[KPM_MAX_CANDIDATES] */
static u32 g_step;                 /* 0=none, 1..4 = last dispatched op stage */
static struct task_struct *g_watch_task;

static kpm_ctx_t g_state;          /* cached kernel copy of camera/aim state */
static kpm_candidate_t g_cands[KPM_MAX_CANDIDATES];
static u32 g_cand_count;
static float g_final_quat[4];
static u64 g_best_player;
static float g_best_head[3];

/* ======================= CONFIG (ctl0 adjustable) ======================= */
static float cfg_fov = CFG_FOV_PIXELS;
static float cfg_max_dist = CFG_MAX_DISTANCE;
static float cfg_smooth = CFG_SMOOTH;
static float cfg_head_y = CFG_HEAD_Y_OFFSET;
static int   cfg_use_head_collider = CFG_USE_HEAD_COLLIDER;

/* ======================= SMALL HELPERS ======================= */
static int k_streq(const char *a, const char *b)
{
    while (*a && *b) { if (*a != *b) return 0; a++; b++; }
    return *a == *b;
}

static int k_strprefix(const char *s, const char *prefix)
{
    while (*prefix) { if (*s != *prefix) return 0; s++; prefix++; }
    return 1;
}

static int k_strcontains(const char *hay, const char *needle, int maxlen)
{
    int n = 0;
    while (needle[n]) n++;
    if (!n) return 1;
    for (int i = 0; i + n <= maxlen && hay[i]; i++) {
        int j = 0;
        while (j < n && hay[i + j] == needle[j]) j++;
        if (j == n) return 1;
    }
    return 0;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static u64 parse_hex(const char *s)
{
    u64 v = 0;
    while (*s) {
        int h = hexval(*s++);
        if (h < 0) break;
        v = (v << 4) | (u64)h;
    }
    return v;
}

static float parse_float(const char *s)
{
    float ipart = 0.0f, fpart = 0.0f, fdiv = 1.0f;
    int i = 0;
    while (s[i] >= '0' && s[i] <= '9') { ipart = ipart * 10.0f + (s[i] - '0'); i++; }
    if (s[i] == '.') {
        i++;
        while (s[i] >= '0' && s[i] <= '9') {
            fpart = fpart * 10.0f + (s[i] - '0'); fdiv *= 10.0f; i++;
        }
    }
    return ipart + fpart / fdiv;
}

static char *find_nl(char *s, char *end)
{
    while (s < end && *s != '\n') s++;
    return s < end ? s : 0;
}

/* Resolve a kernel symbol, also trying CFI jump-table and arm64 prefixes. */
static unsigned long resolve_sym(const char *name)
{
    unsigned long a = kallsyms_lookup_name(name);
    if (a) return a;
    char buf[128];
    snprintf(buf, sizeof(buf), "%s.cfi_jt", name);
    a = kallsyms_lookup_name(buf);
    if (a) return a;
    snprintf(buf, sizeof(buf), "__arm64_%s", name);
    return kallsyms_lookup_name(buf);
}

/* Kernel file read: /proc/<pid>/maps or /proc/<pid>/cmdline */
static int read_proc_file(int tgid, const char *suffix, char *buf, int bufsz)
{
    char path[64];
    struct file *fp;
    loff_t pos = 0;
    int n;

    snprintf(path, sizeof(path), "/proc/%d/%s", tgid, suffix);
    fp = filp_open(path, O_RDONLY, 0);
    if (IS_ERR(fp)) return -1;
    n = (int)kernel_read(fp, buf, bufsz - 1, &pos);
    filp_close(fp, 0);
    if (n < 0) return -1;
    buf[n] = '\0';
    return n;
}

/* ======================= 1. GAME PROCESS DETECTION ======================= */
static int verify_game_cmdline(int tgid)
{
    char cmd[512];
    if (read_proc_file(tgid, "cmdline", cmd, sizeof(cmd)) <= 0) return 0;
    return k_strcontains(cmd, GAME_PKG_HINT, (int)sizeof(cmd));
}

static int find_game_task(void)
{
    struct task_struct *p = g_init_task;
    int steps = 0;
    const struct task_struct_offset *o = &task_struct_offset;

    if (!g_init_task || o->tasks_offset < 0 || o->comm_offset < 0 ||
        o->tgid_offset < 0 || o->pid_offset < 0 || o->mm_offset < 0) return 0;

    do {
        struct list_head *head = (struct list_head *)((uintptr_t)p + o->tasks_offset);
        p = (struct task_struct *)((uintptr_t)head->next - o->tasks_offset);
        if (!p || is_bad_address(p)) return 0;
        if (++steps > 8192) return 0;

        /* must be a user-space thread group leader with mm */
        if (*(struct mm_struct **)((uintptr_t)p + o->mm_offset) == 0) continue;
        int tgid = *(int *)((uintptr_t)p + o->tgid_offset);
        int pid  = *(int *)((uintptr_t)p + o->pid_offset);
        if (tgid != pid || tgid <= 1) continue;

        const char *comm = (const char *)((uintptr_t)p + o->comm_offset);
        if (!k_strprefix(comm, GAME_COMM_PREFIX)) continue;
        if (!verify_game_cmdline(tgid)) continue;
        return tgid;
    } while (p != g_init_task);
    return 0;
}

/* ======================= 2. libil2cpp.so DETECTION ======================= */
static u64 find_libil2cpp_base(int tgid)
{
    static char buf[131072];
    int n = read_proc_file(tgid, "maps", buf, sizeof(buf));
    if (n <= 0) return 0;

    u64 first_found = 0;
    char *cur = buf, *end = buf + n;
    while (cur < end) {
        char *nl = find_nl(cur, end);
        char *line_end = nl ? nl : end;
        *line_end = '\0';

        /* format: start-end perms offset dev inode [pathname] */
        char *dash = (char *)strchr(cur, '-');
        char *sp = (char *)strchr(cur, ' ');
        if (dash && sp && dash > cur && dash < sp) {
            char *p = sp + 1;      /* perms */
            while (*p == ' ') p++;
            while (*p && *p != ' ') p++; /* skip perms */
            while (*p == ' ') p++;
            u64 file_off = parse_hex(p); /* offset */

            /* skip dev and inode; remainder is pathname */
            char *path = p;
            for (int i = 0; i < 3 && *path; i++) {
                while (*path && *path != ' ') path++;
                while (*path == ' ') path++;
            }
            if (k_strcontains(path, "libil2cpp.so", (int)(line_end - path))) {
                u64 start = parse_hex(cur);
                if (file_off == 0) return start; /* exact ELF load bias */
                if (!first_found) first_found = start;
            }
        }
        if (!nl) break;
        cur = nl + 1;
    }
    return first_found;
}

/* ======================= 3. KERNEL MATH (no libm in kernel) ======================= */
static float k_sqrtf(float x)
{
    if (x <= 0.0f) return 0.0f;
    union { float f; u32 u; } v;
    v.f = x;
    v.u = (v.u >> 1) + 0x1fc00000u; /* IEEE exponent half + bias adjust */
    float y = v.f;
    y = 0.5f * (y + x / y);
    y = 0.5f * (y + x / y);
    y = 0.5f * (y + x / y);
    return y;
}

static float k_sinf(float x)
{
    /* x in [-pi, pi] */
    if (x < -3.14159265f || x > 3.14159265f) return 0.0f;
    if (x > 1.5707963f)  x = 3.14159265f - x;
    if (x < -1.5707963f) x = -3.14159265f - x;
    float x2 = x * x;
    return x * (1.0f + x2 * (-0.16666667f + x2 * (0.00833333f + x2 * (-0.00019841f + x2 * 0.00000276f))));
}

static float k_atanf(float x)
{
    if (x < 0.0f) return -k_atanf(-x);
    if (x > 1.0f) return 1.5707963f - k_atanf(1.0f / x);
    int n = 0;
    while (x > 0.05f && n < 8) {
        x = x / (1.0f + k_sqrtf(1.0f + x * x)); /* atan(x) = 2*atan(x/(1+sqrt(1+x^2))) */
        n++;
    }
    float x2 = x * x;
    float a = x * (1.0f - x2 / 3.0f + x2 * x2 / 5.0f - x2 * x2 * x2 / 7.0f);
    return a * (float)(1 << n);
}

static float k_acosf(float d)
{
    if (d >= 1.0f) return 0.0f;
    if (d <= -1.0f) return 3.14159265f;
    float s = k_sqrtf(1.0f - d * d);
    if (d >= 0.0f) return 1.5707963f - k_atanf(d / s);
    return 1.5707963f + k_atanf(-d / s);
}

static float v_len(float x, float y, float z)
{
    float s = x * x + y * y + z * z;
    return k_sqrtf(s);
}

static float q_len(const float q[4])
{
    return k_sqrtf(q[0]*q[0] + q[1]*q[1] + q[2]*q[2] + q[3]*q[3]);
}

/* Unity Quaternion.LookRotation(Vector3 forward), up = (0,1,0) */
static void unity_look_rotation(float fx, float fy, float fz, float q[4])
{
    float fl = v_len(fx, fy, fz);
    if (fl < 1e-6f) { q[0] = 0; q[1] = 0; q[2] = 0; q[3] = 1; return; }
    fx /= fl; fy /= fl; fz /= fl;

    /* xAxis = normalize(cross(up=(0,1,0), forward)) = (fz, 0, -fx) */
    float rx = fz, ry = 0.0f, rz = -fx;
    float rl = v_len(rx, ry, rz);
    if (rl < 1e-6f) {
        fx += 1e-4f;
        fl = v_len(fx, fy, fz);
        fx /= fl; fy /= fl; fz /= fl;
        rx = fz; ry = 0.0f; rz = -fx;
        rl = v_len(rx, ry, rz);
        if (rl < 1e-6f) { q[0] = 0; q[1] = 0; q[2] = 0; q[3] = 1; return; }
    }
    rx /= rl; ry /= rl; rz /= rl;

    /* yAxis = cross(forward, right) */
    float ux = fy * rz - fz * ry;
    float uy = fz * rx - fx * rz;
    float uz = fx * ry - fy * rx;

    /* rotation matrix columns: [right, up, forward] */
    float m00 = rx, m01 = ux, m02 = fx;
    float m10 = ry, m11 = uy, m12 = fy;
    float m20 = rz, m21 = uz, m22 = fz;

    float trace = m00 + m11 + m22;
    if (trace > 0.0f) {
        float s = k_sqrtf(trace + 1.0f) * 2.0f;
        q[3] = 0.25f * s;
        q[0] = (m21 - m12) / s;
        q[1] = (m02 - m20) / s;
        q[2] = (m10 - m01) / s;
    } else if (m00 > m11 && m00 > m22) {
        float s = k_sqrtf(1.0f + m00 - m11 - m22) * 2.0f;
        q[3] = (m21 - m12) / s;
        q[0] = 0.25f * s;
        q[1] = (m01 + m10) / s;
        q[2] = (m02 + m20) / s;
    } else if (m11 > m22) {
        float s = k_sqrtf(1.0f + m11 - m00 - m22) * 2.0f;
        q[3] = (m02 - m20) / s;
        q[0] = (m01 + m10) / s;
        q[1] = 0.25f * s;
        q[2] = (m12 + m21) / s;
    } else {
        float s = k_sqrtf(1.0f + m22 - m00 - m11) * 2.0f;
        q[3] = (m10 - m01) / s;
        q[0] = (m02 + m20) / s;
        q[1] = (m12 + m21) / s;
        q[2] = 0.25f * s;
    }
    float l = q_len(q);
    if (l > 1e-6f) { q[0] /= l; q[1] /= l; q[2] /= l; q[3] /= l; }
}

static void slerp_quat(const float a[4], const float b[4], float t, float out[4])
{
    float dot = a[0]*b[0] + a[1]*b[1] + a[2]*b[2] + a[3]*b[3];
    float bx = b[0], by = b[1], bz = b[2], bw = b[3];
    if (dot < 0.0f) { dot = -dot; bx = -bx; by = -by; bz = -bz; bw = -bw; }
    if (dot > 0.9995f || t >= 0.999f) {
        out[0] = a[0] + (bx - a[0]) * t;
        out[1] = a[1] + (by - a[1]) * t;
        out[2] = a[2] + (bz - a[2]) * t;
        out[3] = a[3] + (bw - a[3]) * t;
    } else {
        float theta = k_acosf(dot);
        float s = k_sinf(theta);
        if (s < 1e-6f) { theta = 0.0f; s = 1.0f; }
        float k1 = k_sinf((1.0f - t) * theta) / s;
        float k2 = k_sinf(t * theta) / s;
        out[0] = a[0] * k1 + bx * k2;
        out[1] = a[1] * k1 + by * k2;
        out[2] = a[2] * k1 + bz * k2;
        out[3] = a[3] * k1 + bw * k2;
    }
    float l = q_len(out);
    if (l > 1e-6f) { out[0] /= l; out[1] /= l; out[2] /= l; out[3] /= l; }
}

/* ======================= 4. KERNEL AIMBOT DECISION ======================= */
static int choose_best_target(float final_q[4])
{
    float cx = (float)g_state.screen_w * 0.5f;
    float cy = (float)g_state.screen_h * 0.5f;
    int best = -1;
    float best_score = 1e30f;

    for (u32 i = 0; i < g_cand_count && i < KPM_MAX_CANDIDATES; i++) {
        kpm_candidate_t *c = &g_cands[i];
        if (!c->player || c->sz <= 0.0f) continue; /* behind camera */
        if (c->hp < CFG_MIN_HP) continue;

        float dx = c->sx - cx, dy = c->sy - cy;
        float px = k_sqrtf(dx * dx + dy * dy);
        if (cfg_fov > 0.0f && px > cfg_fov) continue;

        float hy = c->hy + cfg_head_y;
        float d = v_len(c->hx - g_state.cam_pos[0],
                        hy - g_state.cam_pos[1],
                        c->hz - g_state.cam_pos[2]);
        if (d < CFG_MIN_DIST || d > cfg_max_dist) continue;

        float score = CFG_PREFER_CROSSHAIR ? px : d;
        if (score < best_score) {
            best_score = score;
            best = (int)i;
            g_best_head[0] = c->hx;
            g_best_head[1] = hy;
            g_best_head[2] = c->hz;
            g_best_player = c->player;
        }
    }
    if (best < 0) return 0;

    /* aim origin (get_AimStartPostion) -> head world position */
    float ox = g_state.aim_origin[0], oy = g_state.aim_origin[1], oz = g_state.aim_origin[2];
    if (v_len(ox, oy, oz) < 1e-4f) {
        ox = g_state.cam_pos[0]; oy = g_state.cam_pos[1]; oz = g_state.cam_pos[2];
    }
    float dir[4];
    unity_look_rotation(g_best_head[0] - ox,
                        g_best_head[1] - oy,
                        g_best_head[2] - oz, dir);

    if (cfg_smooth < 0.999f && q_len(g_state.cur_aim_quat) > 0.1f) {
        slerp_quat(g_state.cur_aim_quat, dir, cfg_smooth, final_q);
    } else {
        final_q[0] = dir[0]; final_q[1] = dir[1];
        final_q[2] = dir[2]; final_q[3] = dir[3];
    }
    return 1;
}

/* ======================= 5. USER PAYLOAD INJECTION ======================= */
static int vm_rw(struct task_struct *tsk, unsigned long addr, void *buf, int len, int write)
{
    unsigned int flags = KP_FOLL_FORCE | (write ? KP_FOLL_WRITE : 0U);
    return f_access_process_vm(tsk, addr, buf, len, flags);
}

static int ensure_injected(struct task_struct *tsk)
{
    if (g_injected) return 1;
    if (!f_vm_mmap || !f_access_process_vm) return 0;
    if (current->mm != tsk->mm) return 0; /* must run in game thread context */

    unsigned long rx = f_vm_mmap(NULL, 0, KP_PAGE_SIZE,
                                KP_PROT_READ | KP_PROT_EXEC,
                                KP_MAP_PRIVATE | KP_MAP_ANONYMOUS, 0);
    if (IS_ERR_VALUE(rx) || !rx) return 0;

    unsigned long rw = f_vm_mmap(NULL, 0, KP_PAGE_SIZE * 2,
                                KP_PROT_READ | KP_PROT_WRITE,
                                KP_MAP_PRIVATE | KP_MAP_ANONYMOUS, 0);
    if (IS_ERR_VALUE(rw) || !rw) return 0;

    /* Write ARM64 PIC executor into the RX page (FOLL_FORCE allows writing) */
    if (vm_rw(tsk, rx, (void *)payload_code, (int)payload_code_len, 1) !=
        (int)payload_code_len) {
        pr_warn("[aimbot_kpm] payload write failed\n");
        return 0;
    }
    kpm_ctx_t zero_ctx;
    memset(&zero_ctx, 0, sizeof(zero_ctx));
    if (vm_rw(tsk, rw, &zero_ctx, sizeof(zero_ctx), 1) != (int)sizeof(zero_ctx)) return 0;
    memset(g_cands, 0, sizeof(g_cands));
    if (vm_rw(tsk, rw + KP_PAGE_SIZE, g_cands, sizeof(g_cands), 1) != (int)sizeof(g_cands)) return 0;

    g_payload_addr = rx;
    g_ctx_addr = rw;
    g_results_addr = rw + KP_PAGE_SIZE;
    g_injected = 1;
    g_step = 0;
    g_awaiting = 0;
    pr_info("[aimbot_kpm] payload injected: pc=%llx ctx=%llx results=%llx (%u bytes)\n",
            (u64)rx, (u64)rw, (u64)g_results_addr, payload_code_len);
    return 1;
}

/* Write next operation into user ctx and redirect this thread's user PC */
static void dispatch_op(struct pt_regs *regs, struct task_struct *tsk, u32 op)
{
    kpm_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.op = op;
    ctx.base = g_lib_base;             /* base + RVA applied by payload */
    ctx.results_user = g_results_addr;
    ctx.a0 = g_state.local_player;
    ctx.b0 = (u8)cfg_use_head_collider;
    ctx.f0 = (float)CFG_MIN_HP;
    memcpy(ctx.aim_quat, g_final_quat, sizeof(g_final_quat));
    ctx.orig_pc = regs->pc;            /* user PC right after svc #0 */
    ctx.orig_x0 = regs->regs[0];       /* original syscall result to restore */
    ctx.req_magic = KPM_REQ_MAGIC;

    if (vm_rw(tsk, g_ctx_addr, &ctx, sizeof(ctx), 1) != (int)sizeof(ctx)) return;

    /* redirect syscall return into our EL0 executor (x0 = kpm_ctx_t*) */
    regs->pc = g_payload_addr;
    regs->regs[0] = g_ctx_addr;
}

static void consume_step(u32 step)
{
    kpm_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (vm_rw(current, g_ctx_addr, &ctx, sizeof(ctx), 0) != (int)sizeof(ctx)) return;
    if (ctx.err) {
        pr_warn("[aimbot_kpm] payload err=%u step=%u base=%llx\n", ctx.err, step, (u64)g_lib_base);
        return;
    }
    if (ctx.ack_magic != KPM_ACK_MAGIC) return;

    switch (step) {
    case 1: /* OP_BATCH_GET_CAMERA done */
        g_state.local_player = ctx.local_player;
        g_state.camera = ctx.camera;
        g_state.screen_w = ctx.screen_w;
        g_state.screen_h = ctx.screen_h;
        memcpy(g_state.cam_pos, ctx.cam_pos, sizeof(ctx.cam_pos));
        memcpy(g_state.aim_origin, ctx.aim_origin, sizeof(ctx.aim_origin));
        memcpy(g_state.cur_aim_quat, ctx.cur_aim_quat, sizeof(ctx.cur_aim_quat));
        break;
    case 2: /* OP_SCAN_PLAYERS done */
        g_cand_count = ctx.candidate_count;
        if (g_cand_count > KPM_MAX_CANDIDATES) g_cand_count = KPM_MAX_CANDIDATES;
        if (g_cand_count)
            vm_rw(current, g_results_addr, g_cands, (int)(g_cand_count * sizeof(kpm_candidate_t)), 0);
        break;
    case 3: /* OP_PROJECT_CANDIDATES done */
        if (g_cand_count)
            vm_rw(current, g_results_addr, g_cands, (int)(g_cand_count * sizeof(kpm_candidate_t)), 0);
        break;
    default:
        break;
    }
}

/* ======================= 6. SYSCALL TRIGGER (game main thread) ======================= */
static void before_trigger(hook_fargs4_t *a, void *udata)
{
    a->local.data0 = 0;
    if (!g_ready || !g_enabled || g_busy) return;
    if (!f_ktime_get_ns) return;

    u64 now = f_ktime_get_ns();
    if (now - g_last_tick_ns < CFG_TICK_INTERVAL_NS) return;

    struct task_struct *tsk = current;
    if (!tsk->mm) return;
    int tgid = *(int *)((uintptr_t)tsk + task_struct_offset.tgid_offset);
    int pid  = *(int *)((uintptr_t)tsk + task_struct_offset.pid_offset);
    if (tgid != g_game_tgid || pid != g_game_tgid) return; /* Unity main thread only */

    g_last_tick_ns = now;
    a->local.data0 = 1; /* do the aimbot tick in after_trigger */
}

static void after_trigger(hook_fargs4_t *a, void *udata)
{
    if (a->local.data0 != 1) return;
    struct pt_regs *regs = (struct pt_regs *)a->arg0; /* __arm64_sys_* takes pt_regs* */
    if (!regs || is_bad_address(regs)) return;
    struct task_struct *tsk = current;

    if (g_busy) return;
    g_busy = 1;

    if (!ensure_injected(tsk)) goto out;

    /* Consume ACK of the PREVIOUS dispatched op, then dispatch the NEXT op. */
    if (g_awaiting) {
        consume_step(g_step);
        g_awaiting = 0;
    }

    u32 next_op;
    switch (g_step) {
    case 0:
        next_op = OP_BATCH_GET_CAMERA;  g_step = 1; break;
    case 1:
        next_op = OP_SCAN_PLAYERS;      g_step = 2; break;
    case 2:
        next_op = OP_PROJECT_CANDIDATES; g_step = 3; break;
    case 3:
        if (g_cand_count && choose_best_target(g_final_quat)) {
            next_op = OP_SET_AIM_ROTATION; g_step = 4;
        } else {
            next_op = OP_BATCH_GET_CAMERA; g_step = 1;
        }
        break;
    default:
        next_op = OP_BATCH_GET_CAMERA;  g_step = 1; break;
    }
    dispatch_op(regs, tsk, next_op);
    g_awaiting = 1;

out:
    g_busy = 0;
}

/* ======================= 7. WATCHDOG KTHREAD ======================= */
static int game_watchdog(void *data)
{
    int last_tgid = 0;
    while (!g_stop) {
        int tgid = find_game_task();
        if (!tgid) {
            if (last_tgid) {
                pr_info("[aimbot_kpm] game closed (pid=%d), waiting for game...\n", last_tgid);
                g_ready = 0;
                g_injected = 0;
                g_lib_base = 0;
                g_game_tgid = 0;
                g_awaiting = 0;
                memset(&g_state, 0, sizeof(g_state));
                last_tgid = 0;
            }
            f_msleep(CFG_WATCH_INTERVAL_MS);
            continue;
        }
        if (tgid != last_tgid) {
            last_tgid = tgid;
            g_game_tgid = tgid;
            g_injected = 0;
            g_ready = 0;
            pr_info("[aimbot_kpm] GAME DETECTED: pid=%d pkg=%s\n", tgid, GAME_PKG_HINT);
        }
        u64 base = find_libil2cpp_base(tgid);
        if (!base) {
            f_msleep(500);
            continue;
        }
        if (base != g_lib_base || !g_ready) {
            g_lib_base = base;
            g_injected = 0;
            g_step = 0;
            g_awaiting = 0;
            memset(&g_state, 0, sizeof(g_state));
            /* kernel applies base + RVA for every dump.cs offset */
            pr_info("[aimbot_kpm] libil2cpp.so base=%llx"
                    " | CurrentLocalPlayer=%llx UpdateAiming=%llx SetAimRotation=%llx\n",
                    (u64)base,
                    (u64)(base + RVA_CURRENT_LOCAL_PLAYER),
                    (u64)(base + RVA_UPDATE_AIMING),
                    (u64)(base + RVA_SET_AIM_ROTATION));
            g_ready = 1;
        }
        f_msleep(CFG_WATCH_INTERVAL_MS);
    }
    return 0;
}

/* ======================= 8. KPM ENTRY / CONTROL / EXIT ======================= */
static long aimbot_ctl0(const char *args, char *__user out_msg, int outlen)
{
    if (!args) return 0;
    if (k_streq(args, "on")) {
        g_enabled = 1;
        pr_info("[aimbot_kpm] ENABLED\n");
    } else if (k_streq(args, "off")) {
        g_enabled = 0;
        pr_info("[aimbot_kpm] DISABLED\n");
    } else if (k_strprefix(args, "fov=")) {
        float v = parse_float(args + 4);
        if (v >= 0.0f && v <= 2000.0f) { cfg_fov = v; pr_info("[aimbot_kpm] fov=%.1f\n", cfg_fov); }
    } else if (k_strprefix(args, "dist=")) {
        float v = parse_float(args + 5);
        if (v > 0.0f && v <= 500.0f) { cfg_max_dist = v; pr_info("[aimbot_kpm] dist=%.1f\n", cfg_max_dist); }
    } else if (k_strprefix(args, "smooth=")) {
        float v = parse_float(args + 7);
        if (v > 0.0f && v <= 1.0f) { cfg_smooth = v; pr_info("[aimbot_kpm] smooth=%.3f\n", cfg_smooth); }
    } else if (k_strprefix(args, "head_y=")) {
        cfg_head_y = parse_float(args + 7);
        pr_info("[aimbot_kpm] head_y=%.3f\n", cfg_head_y);
    } else if (k_streq(args, "collider")) {
        cfg_use_head_collider = 1;
        pr_info("[aimbot_kpm] head source = HeadCollider.bounds.center\n");
    } else if (k_streq(args, "bone")) {
        cfg_use_head_collider = 0;
        pr_info("[aimbot_kpm] head source = HeadBoneTransform.position\n");
    } else if (k_streq(args, "status")) {
        char msg[256];
        int n = snprintf(msg, sizeof(msg),
                         "enabled=%d game_pid=%d lib_base=%llx ready=%d injected=%d fov=%.1f dist=%.1f smooth=%.2f",
                         g_enabled, g_game_tgid, (u64)g_lib_base, g_ready, g_injected,
                         cfg_fov, cfg_max_dist, cfg_smooth);
        if (outlen > 0 && out_msg) compat_copy_to_user(out_msg, msg, n < outlen ? n : outlen);
    }
    return 0;
}

static long aimbot_init(const char *args, const char *event, void *__user reserved)
{
    pr_info("[aimbot_kpm] init: %s\n", args ? args : "(no args)");
    if (args && k_strcontains(args, "fov=", 1024)) aimbot_ctl0(args, 0, 0);

    /* task_struct_offset is exported by KernelPatch; init_task from kallsyms */
    g_init_task = (struct task_struct *)resolve_sym("init_task");
    if (!g_init_task) g_init_task = (struct task_struct *)resolve_sym("__init_task");
    SYM_RESOLVE(f_access_process_vm, "access_process_vm");
    SYM_RESOLVE(f_vm_mmap, "vm_mmap");
    SYM_RESOLVE(f_kthread_create_on_node, "kthread_create_on_node");
    SYM_RESOLVE(f_wake_up_process, "wake_up_process");
    SYM_RESOLVE(f_kthread_stop, "kthread_stop");
    SYM_RESOLVE(f_msleep, "msleep");
    SYM_RESOLVE(f_ktime_get_ns, "ktime_get_ns");

    if (!g_init_task || !f_access_process_vm || !f_vm_mmap ||
        !f_kthread_create_on_node || !f_wake_up_process || !f_kthread_stop ||
        !f_msleep || !f_ktime_get_ns) {
        pr_err("[aimbot_kpm] required kernel symbols missing\n");
        return -EINVAL;
    }

    /* arm64 GKI has CONFIG_HAVE_SYSCALL_WRAPPERS: __arm64_sys_clock_gettime
     * receives (const struct pt_regs *regs) as its only argument, so a
     * per-syscall hook (narg=1) gives us the pt_regs to redirect user PC.
     * Unlike hook_syscalln_gated, this is NOT blocked by KP's su uid gate. */
    if (!has_syscall_wrapper) {
        pr_err("[aimbot_kpm] kernel has no syscall wrapper; PC redirection unsupported\n");
        return -EINVAL;
    }
    hook_err_t err = hook_syscalln(CFG_TRIGGER_NR, 1, before_trigger, after_trigger, 0);
    if (err) {
        pr_err("[aimbot_kpm] hook_syscalln(%d) failed: %d\n", CFG_TRIGGER_NR, err);
        return -EIO;
    }
    g_hook_installed = 1;
    pr_info("[aimbot_kpm] hooked syscall %d (clock_gettime), waiting for game...\n", CFG_TRIGGER_NR);

    g_stop = 0;
    g_watch_task = f_kthread_create_on_node(game_watchdog, 0, -1, "aimbot_kpm_wd");
    if (IS_ERR(g_watch_task) || !g_watch_task) {
        pr_err("[aimbot_kpm] kthread create failed\n");
        return -ENOMEM;
    }
    f_wake_up_process(g_watch_task);
    return 0;
}

static long aimbot_exit(void *__user reserved)
{
    g_stop = 1;
    g_ready = 0;
    if (g_hook_installed) {
        unhook_syscalln(CFG_TRIGGER_NR, before_trigger, after_trigger);
        g_hook_installed = 0;
    }
    if (g_watch_task && !IS_ERR(g_watch_task)) {
        f_kthread_stop(g_watch_task);
        g_watch_task = 0;
    }
    pr_info("[aimbot_kpm] unloaded\n");
    return 0;
}

KPM_INIT(aimbot_init);
KPM_CTL0(aimbot_ctl0);
KPM_EXIT(aimbot_exit);
