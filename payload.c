/*
 * payload.c - Freestanding ARM64 PIC executor injected by the APatch KPM.
 *
 * Executes batched IL2CPP calls requested by kernel/main.c inside the game's
 * own address space, on the game's own main thread. No libc dependency.
 * All aimbot logic (target selection, FOV, rotation) stays in kernel/main.c.
 */
#include "kpm_abi.h"

typedef unsigned short u16;

typedef struct { float x, y, z; } Vec3;
typedef struct { float x, y, z, w; } Quat;
typedef struct { Vec3 m_Center; Vec3 m_Extents; } Bounds;

/* ==================== freestanding helpers ==================== */
static int str_eq(const char *a, const char *b)
{
	while (*a && *b) { if (*a != *b) return 0; a++; b++; }
	return *a == *b;
}

static int str_contains(const char *hay, const char *needle, int maxlen)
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

static char *find_newline(char *s)
{
	while (*s && *s != '\n') s++;
	return *s ? s : 0;
}

static long sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5)
{
	register long x8 __asm__("x8") = nr;
	register long x0 __asm__("x0") = a0;
	register long x1 __asm__("x1") = a1;
	register long x2 __asm__("x2") = a2;
	register long x3 __asm__("x3") = a3;
	register long x4 __asm__("x4") = a4;
	register long x5 __asm__("x5") = a5;
	__asm__ volatile("svc #0"
		: "+r"(x0)
		: "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
		: "memory");
	return x0;
}

#define NR_READ   63
#define NR_OPENAT 56
#define NR_CLOSE  57
#define AT_FDCWD  (-100)

static u64 lib_base_from_maps(const char *libname)
{
	char buf[4096];
	long fd = sc6(NR_OPENAT, AT_FDCWD, (long)"/proc/self/maps", 0, 0, 0, 0);
	if (fd < 0) return 0;
	u64 found = 0;
	int leftover = 0;
	for (;;) {
		long n = sc6(NR_READ, fd, (long)(buf + leftover),
			     (long)(sizeof(buf) - (u32)leftover - 1), 0, 0, 0);
		if (n <= 0) break;
		int total = leftover + (int)n;
		buf[total] = '\0';
		char *line = buf, *end;
		while ((end = find_newline(line)) != 0) {
			*end = '\0';
			if (str_contains(line, libname, 512)) {
				found = parse_hex(line);
				break;
			}
			line = end + 1;
		}
		if (found) break;
		leftover = (int)(buf + total - line);
		if (leftover > 0)
			for (int i = 0; i < leftover; i++) buf[i] = line[i];
		if (n < (long)(sizeof(buf) - (u32)leftover - 1)) break;
	}
	sc6(NR_CLOSE, fd, 0, 0, 0, 0, 0);
	return found;
}

/* ==================== ELF64 dynamic symbol lookup ==================== */
#define DT_NULL      0
#define DT_HASH      4
#define DT_STRTAB    5
#define DT_SYMTAB    6
#define DT_STRSZ     10
#define DT_SYMENT    11
#define DT_GNU_HASH  0x6ffffef5ULL

typedef struct { u64 d_tag, d_val; } Elf64_Dyn;
typedef struct {
	u32 st_name; u8 st_info, st_other; u16 st_shndx; u64 st_value, st_size;
} Elf64_Sym;

static u64 elf_sym(u64 base, const char *name)
{
	if (!base) return 0;
	u64 phoff = *(u32 *)(base + 0x20);
	u16 phentsize = *(u16 *)(base + 0x36);
	u16 phnum = *(u16 *)(base + 0x38);
	u64 dyn = 0, strtab = 0, symtab = 0, hash = 0, gnu_hash = 0;
	u64 strsz = 0, syment = sizeof(Elf64_Sym);

	for (u16 i = 0; i < phnum; i++) {
		u64 ph = base + phoff + (u64)i * phentsize;
		if (*(u32 *)ph != 2 /* PT_DYNAMIC */) continue;
		u64 p_vaddr = *(u64 *)(ph + 0x10);
		u64 p_filesz = *(u64 *)(ph + 0x20);
		dyn = base + p_vaddr;
		for (u64 j = 0; j < p_filesz / sizeof(Elf64_Dyn); j++) {
			Elf64_Dyn *d = (Elf64_Dyn *)(dyn + j * sizeof(Elf64_Dyn));
			if (d->d_tag == DT_NULL) break;
			switch (d->d_tag) {
			case DT_HASH:     hash = d->d_val; break;
			case DT_GNU_HASH: gnu_hash = d->d_val; break;
			case DT_STRTAB:   strtab = d->d_val; break;
			case DT_SYMTAB:   symtab = d->d_val; break;
			case DT_STRSZ:    strsz = d->d_val; break;
			case DT_SYMENT:   syment = d->d_val; break;
			}
		}
		break;
	}
	if (!symtab || !strtab || !syment) return 0;

	u32 nsyms = 0;
	if (hash) {
		nsyms = ((u32 *)hash)[1];
	} else if (gnu_hash) {
		u32 nbuckets = *(u32 *)gnu_hash;
		u32 symoffset = *(u32 *)(gnu_hash + 4);
		u32 bloom_size = *(u32 *)(gnu_hash + 8);
		u64 buckets = gnu_hash + 16 + (u64)bloom_size * 8;
		u64 chains = buckets + (u64)nbuckets * 4;
		u32 max_idx = symoffset;
		for (u32 b = 0; b < nbuckets; b++) {
			u32 s = *(u32 *)(buckets + b * 4);
			if (s < symoffset) continue;
			u32 c = s - symoffset;
			while (!(*(u32 *)(chains + c * 4) & 1)) c++;
			if (s + c + 1 > max_idx) max_idx = s + c + 1;
		}
		nsyms = max_idx;
	}
	if (!nsyms || nsyms > 200000) return 0;

	for (u32 i = 1; i < nsyms; i++) {
		Elf64_Sym *s = (Elf64_Sym *)(symtab + (u64)i * syment);
		if (!s->st_value || s->st_name >= strsz) continue;
		if (str_eq((const char *)(strtab + s->st_name), name)) return s->st_value;
	}
	return 0;
}

/* ==================== IL2CPP exports ==================== */
typedef void *(*fn_domain_get)(void);
typedef void *(*fn_domain_get_assemblies)(void *, void *);
typedef void *(*fn_assembly_get_image)(void *);
typedef void *(*fn_class_from_name)(void *, const char *, const char *);
typedef void *(*fn_class_get_type)(void *);
typedef void *(*fn_type_get_object)(void *);
typedef u32 (*fn_array_length)(void *);
typedef void *(*fn_array_get_element)(void *, u32);
typedef void *(*fn_thread_attach)(void *);

static fn_domain_get f_domain_get;
static fn_domain_get_assemblies f_domain_get_assemblies;
static fn_assembly_get_image f_assembly_get_image;
static fn_class_from_name f_class_from_name;
static fn_class_get_type f_class_get_type;
static fn_type_get_object f_type_get_object;
static fn_array_length f_array_length;
static fn_array_get_element f_array_get_element;
static u64 g_il2cpp_base;
static void *g_player_type;

static int init_il2cpp(u64 base)
{
	if (g_il2cpp_base == base && g_player_type) return 1;
	g_il2cpp_base = base;
	f_domain_get           = (fn_domain_get)elf_sym(base, "il2cpp_domain_get");
	f_domain_get_assemblies= (fn_domain_get_assemblies)elf_sym(base, "il2cpp_domain_get_assemblies");
	f_assembly_get_image   = (fn_assembly_get_image)elf_sym(base, "il2cpp_assembly_get_image");
	f_class_from_name      = (fn_class_from_name)elf_sym(base, "il2cpp_class_from_name");
	f_class_get_type       = (fn_class_get_type)elf_sym(base, "il2cpp_class_get_type");
	f_type_get_object      = (fn_type_get_object)elf_sym(base, "il2cpp_type_get_object");
	f_array_length         = (fn_array_length)elf_sym(base, "il2cpp_array_length");
	f_array_get_element    = (fn_array_get_element)elf_sym(base, "il2cpp_array_get_element");
	fn_thread_attach attach = (fn_thread_attach)elf_sym(base, "il2cpp_thread_attach");
	if (!f_domain_get || !attach || !f_class_from_name) return 0;
	attach(f_domain_get());
	if (!f_domain_get_assemblies || !f_assembly_get_image ||
	    !f_class_get_type || !f_type_get_object) return 0;

	u64 sz = 0;
	void *domain = f_domain_get();
	void **assemblies = (void **)f_domain_get_assemblies(domain, &sz);
	if (!assemblies) return 0;
	for (u64 i = 0; i < sz; i++) {
		void *img = f_assembly_get_image(assemblies[i]);
		if (!img) continue;
		void *klass = f_class_from_name(img, "COW.GamePlay", "Player");
		if (klass) {
			g_player_type = f_type_get_object(f_class_get_type(klass));
			break;
		}
	}
	return g_player_type != 0;
}

/* ==================== exact ARM64 IL2CPP RVA signatures ==================== */
typedef void *(*f_ptr0)(void);
typedef void *(*f_ptr1)(void *);
typedef int (*f_int1)(void *);
typedef int (*f_int0)(void);
typedef int (*f_bool1)(void *);
typedef int (*f_bool2)(void *, void *);
typedef Bounds (*f_bounds)(void *);
typedef Vec3 (*f_vec3_1)(void *);
typedef Vec3 (*f_vec3_vec3)(void *, Vec3);
typedef Quat (*f_quat_1)(void *);
typedef void (*f_set_aim)(void *, Quat, int);

#define FN(rva, type) ((type)(g_il2cpp_base + (rva)))

/* ==================== batched operations ==================== */
static void batch_get_camera(kpm_ctx_t *ctx)
{
	void *local = FN(RVA_CURRENT_LOCAL_PLAYER, f_ptr0)();
	void *cam   = FN(RVA_CAMERA_GET_MAIN, f_ptr0)();
	ctx->local_player = (u64)local;
	ctx->camera = (u64)cam;
	if (local) {
		Vec3 o = FN(RVA_GET_AIM_START_POSITION, f_vec3_1)(local);
		Quat q = FN(RVA_GET_AIM_ROTATION, f_quat_1)(local);
		ctx->aim_origin[0] = o.x; ctx->aim_origin[1] = o.y; ctx->aim_origin[2] = o.z;
		ctx->cur_aim_quat[0] = q.x; ctx->cur_aim_quat[1] = q.y;
		ctx->cur_aim_quat[2] = q.z; ctx->cur_aim_quat[3] = q.w;
	}
	if (cam) {
		void *tf = FN(RVA_COMPONENT_GET_TRANSFORM, f_ptr1)(cam);
		if (tf) {
			Vec3 p = FN(RVA_TRANSFORM_GET_POSITION, f_vec3_1)(tf);
			ctx->cam_pos[0] = p.x; ctx->cam_pos[1] = p.y; ctx->cam_pos[2] = p.z;
		}
	}
	ctx->screen_w = (u32)FN(RVA_SCREEN_GET_WIDTH, f_int0)();
	ctx->screen_h = (u32)FN(RVA_SCREEN_GET_HEIGHT, f_int0)();
}

static u32 scan_players(kpm_ctx_t *ctx, u64 local, float min_hp, int use_head_collider)
{
	void *arr = FN(RVA_FIND_OBJECTS_OF_TYPE, f_ptr1)(g_player_type);
	if (!arr) return 0;
	u32 n = f_array_length ? f_array_length(arr) : *(u32 *)((u64)arr + 0x18);
	kpm_candidate_t *out = (kpm_candidate_t *)ctx->results_user;
	if (!out) return 0;
	u32 count = 0;
	for (u32 i = 0; i < n && count < KPM_MAX_CANDIDATES; i++) {
		void *slot = f_array_get_element ? f_array_get_element(arr, i)
			: (void *)((u64)arr + 0x20 + (u64)i * 8);
		void *p = slot ? *(void **)slot : 0;
		if (!p || (u64)p == local) continue;
		if (FN(RVA_GET_IS_REALLY_DEAD, f_bool1)(p)) continue;
		int hp = FN(RVA_GET_CUR_HP, f_int1)(p);
		if (hp < min_hp) continue;
		if (FN(RVA_IS_SAME_TEAM, f_bool2)((void *)local, p)) continue;
		if (FN(RVA_IS_LOCAL_TEAMMATE, f_bool1)(p)) continue;
		if (!FN(RVA_PLAYER_IS_VISIBLE, f_bool1)(p)) continue;

		Vec3 head;
		u32 flags = 0;
		void *col = use_head_collider ? FN(RVA_GET_HEAD_COLLIDER, f_ptr1)(p) : 0;
		if (col) {
			Bounds b = FN(RVA_COLLIDER_GET_BOUNDS, f_bounds)(col);
			head = b.m_Center; /* dump.cs: Bounds.m_Center @ 0x8 boxed = +0x0 unboxed */
			flags |= 1;
		} else {
			void *tf = FN(RVA_GET_HEAD_BONE_TRANSFORM, f_ptr1)(p);
			if (!tf) continue;
			head = FN(RVA_TRANSFORM_GET_POSITION, f_vec3_1)(tf);
		}
		kpm_candidate_t *c = &out[count++];
		c->player = (u64)p;
		c->hx = head.x; c->hy = head.y; c->hz = head.z;
		c->sx = 0; c->sy = 0; c->sz = 0;
		c->hp = hp;
		c->team = FN(RVA_GET_TEAM_INDEX, f_int1)(p);
		c->flags = flags;
	}
	return count;
}

static void project_candidates(kpm_ctx_t *ctx)
{
	kpm_candidate_t *out = (kpm_candidate_t *)ctx->results_user;
	if (!out || !ctx->camera || !ctx->candidate_count) return;
	for (u32 i = 0; i < ctx->candidate_count && i < KPM_MAX_CANDIDATES; i++) {
		Vec3 w = {out[i].hx, out[i].hy, out[i].hz};
		Vec3 s = FN(RVA_CAMERA_WORLD_TO_SCREEN, f_vec3_vec3)((void *)ctx->camera, w);
		out[i].sx = s.x; out[i].sy = s.y; out[i].sz = s.z;
	}
}

__attribute__((section(".text.entry"), noinline))
void payload_entry(kpm_ctx_t *ctx);

__attribute__((noinline))
static void payload_exec(kpm_ctx_t *ctx)
{
	u64 base = ctx->base;
	if (!base) { ctx->err = 1; return; }

	switch (ctx->op) {
	case OP_GET_LIB_BASE:
		ctx->ret_u64 = lib_base_from_maps("libil2cpp.so");
		break;
	case OP_BATCH_GET_CAMERA:
		if (!init_il2cpp(base)) { ctx->err = 2; break; }
		batch_get_camera(ctx);
		break;
	case OP_SCAN_PLAYERS:
		if (!init_il2cpp(base)) { ctx->err = 2; break; }
		ctx->candidate_count = scan_players(ctx, ctx->a0, (float)ctx->f0, ctx->b0 != 0);
		ctx->ret_u64 = ctx->candidate_count;
		break;
	case OP_PROJECT_CANDIDATES:
		if (!init_il2cpp(base)) { ctx->err = 2; break; }
		project_candidates(ctx);
		break;
	case OP_SET_AIM_ROTATION: {
		Quat q = {ctx->aim_quat[0], ctx->aim_quat[1], ctx->aim_quat[2], ctx->aim_quat[3]};
		FN(RVA_SET_AIM_ROTATION, f_set_aim)((void *)ctx->a0, q, ctx->b0 != 0);
		break;
	}
	case OP_CURRENT_LOCAL_PLAYER:
		if (!init_il2cpp(base)) { ctx->err = 2; break; }
		ctx->ret_u64 = (u64)FN(RVA_CURRENT_LOCAL_PLAYER, f_ptr0)();
		break;
	case OP_WORLD_TO_SCREEN: {
		if (!init_il2cpp(base)) { ctx->err = 2; break; }
		Vec3 w = {ctx->f0, ctx->f1, ctx->f2};
		Vec3 s = FN(RVA_CAMERA_WORLD_TO_SCREEN, f_vec3_vec3)((void *)ctx->a0, w);
		ctx->f0 = s.x; ctx->f1 = s.y; ctx->f2 = s.z;
		break;
	}
	default:
		ctx->err = 99;
		break;
	}
}

__attribute__((section(".text.entry"), noinline))
void payload_entry(kpm_ctx_t *ctx)
{
	/* Self-flush instruction cache for the freshly written RX page (ARM64) */
	u64 start = (u64)payload_entry & ~0xfffULL;
	for (u64 addr = start; addr < start + 0x10000ULL; addr += 64) {
		__asm__ volatile("dc cvau, %0\n\t ic ivau, %0" :: "r"(addr) : "memory");
	}
	__asm__ volatile("isb" ::: "memory");

	payload_exec(ctx);

	ctx->req_magic = 0;
	ctx->ack_magic = KPM_ACK_MAGIC; /* release: kernel may read results now */

	/* Return control to the hijacked game thread at its original user PC,
	 * restoring the original syscall result in x0. */
	u64 x0 = ctx->orig_x0;
	u64 pc = ctx->orig_pc;
	__asm__ volatile("mov x0, %0\n\t br %1" :: "r"(x0), "r"(pc) : "memory");
	__builtin_unreachable();
}
