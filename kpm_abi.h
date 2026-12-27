/*
 * kpm_abi.h - Shared ABI between the APatch KPM (kernel/main.c) and the
 *             injected ARM64 IL2CPP executor (payload.c).
 *
 * All aimbot decisions happen in KERNEL (main.c):
 *   enemy filter, head world position, FOV/distance scoring, look rotation,
 *   smoothing, and the final SetAimRotation command.
 * The injected payload is only a thin executor for IL2CPP RVA calls inside
 * the game's own address space (ring 0 cannot call managed methods directly).
 */
#ifndef KPM_ABI_H
#define KPM_ABI_H

#ifndef _KP_KTYPES_H_
#include <stdint.h>
typedef uint64_t u64;
typedef uint32_t u32;
typedef uint8_t  u8;
#endif

#define KPM_REQ_MAGIC    0x4B504D31U /* "KPM1" */
#define KPM_ACK_MAGIC    0x4B504D32U /* "KPM2" */
#define KPM_MAX_CANDIDATES 64U

enum kpm_op {
	OP_NOP = 0,
	OP_GET_LIB_BASE      = 1,  /* parse /proc/self/maps -> ret_u64 = libil2cpp.so base */
	OP_BATCH_GET_CAMERA  = 2,  /* local, camera, camPos, aimOrigin, curAimRot, screen size */
	OP_SCAN_PLAYERS      = 3,  /* FindObjectsOfType + filters + head pos -> results page */
	OP_PROJECT_CANDIDATES= 4,  /* WorldToScreenPoint for all candidates -> results page */
	OP_SET_AIM_ROTATION  = 5,  /* apply final quaternion to local Player */
	OP_CURRENT_LOCAL_PLAYER = 6,
	OP_HEAD_COLLIDER     = 7,
	OP_COLLIDER_BOUNDS   = 8,
	OP_IS_REALLY_DEAD    = 9,
	OP_IS_SAME_TEAM      = 10,
	OP_WORLD_TO_SCREEN   = 11,
	OP_LOOK_ROTATION     = 12
};

typedef struct {
	u64 player;       /* 0x00: Il2CppObject* (COW.GamePlay.Player) */
	float hx, hy, hz; /* 0x08: head world position (Bounds.center / HeadBone) */
	float sx, sy, sz; /* 0x14: WorldToScreenPoint(head) (z <= 0 => behind camera) */
	int hp;           /* 0x20: CurHP */
	int team;         /* 0x24: TeamIndex */
	u32 flags;        /* 0x28: bit0 = head came from HeadCollider */
	u32 _pad;         /* 0x2c */
} kpm_candidate_t; /* 0x30 = 48 bytes */

typedef struct {
	volatile u32 req_magic;       /* 0x000: kernel -> payload REQ */
	volatile u32 ack_magic;       /* 0x004: payload -> kernel ACK */
	u32 op;                       /* 0x008: enum kpm_op */
	u32 err;                      /* 0x00c */
	u64 base;                     /* 0x010: libil2cpp.so runtime base */
	u64 results_user;             /* 0x018: user-space kpm_candidate_t[64] page */
	u64 local_player;             /* 0x020: filled by OP_BATCH_GET_CAMERA */
	u64 camera;                   /* 0x028 */
	u64 ret_u64;                  /* 0x030 */
	u32 candidate_count;          /* 0x038: filled by OP_SCAN_PLAYERS */
	u32 screen_w;                 /* 0x03c */
	u32 screen_h;                 /* 0x040 */
	u32 _pad0;                    /* 0x044 */
	float cam_pos[3];             /* 0x048 */
	float aim_origin[3];          /* 0x054: get_AimStartPostion() */
	float cur_aim_quat[4];        /* 0x060: GetAimRotation() */
	float aim_quat[4];            /* 0x070: input for OP_SET_AIM_ROTATION */
	float f0, f1, f2;             /* 0x080: generic float args / return */
	u32 ret_bool;                 /* 0x08c */
	u64 a0, a1;                   /* 0x090: generic pointer args */
	u64 orig_pc;                  /* 0x0a0: user PC to resume after payload */
	u64 orig_x0;                  /* 0x0a8: original syscall return (x0) to restore */
	u8  b0;                       /* 0x0b0: bool arg */
	u8  _pad1[7];                 /* 0x0b1 */
} kpm_ctx_t; /* 0x0b8 bytes */

/* ==================== dump.cs VERIFIED OFFSETS (Assembly-CSharp.dll) ====================
 * In dump.cs: VA = RVA + 0xab641000 (that dumped process only).
 * At runtime ALWAYS use: func = libil2cpp_base + RVA.
 */
#define RVA_CURRENT_LOCAL_PLAYER     0x69ef430ULL /* COW.GameFacade.CurrentLocalPlayer() */
#define RVA_IS_SAME_TEAM             0x69f014cULL /* COW.GameFacade.IsSameTeam(Player,Player) */
#define RVA_IS_LOCAL_TEAMMATE        0x69f0008ULL /* COW.GameFacade.IsLocalTeammate(Player) */
#define RVA_FIND_OBJECTS_OF_TYPE     0x9d7ac18ULL /* UnityEngine.Object.FindObjectsOfType(Type) */

#define RVA_GET_HEAD_COLLIDER        0x6798f40ULL /* Player.get_HeadCollider() */
#define RVA_GET_HEAD_BONE_TRANSFORM  0x679efb4ULL /* Player.get_HeadBoneTransform() */
#define RVA_GET_IS_REALLY_DEAD       0x679c96cULL /* Player.get_IsReallyDead() */
#define RVA_PLAYER_IS_VISIBLE        0x67a0178ULL /* Player.IsVisible() */
#define RVA_GET_CUR_HP               0x6826b98ULL /* Player.get_CurHP() */
#define RVA_GET_TEAM_INDEX           0x67949a8ULL /* Player.get_TeamIndex() */
#define RVA_GET_NICK_NAME            0x6794b14ULL /* Player.get_NickName() */

#define RVA_GET_AIM_ROTATION         0x6786b78ULL /* Player.GetAimRotation() */
#define RVA_SET_AIM_ROTATION         0x679af98ULL /* Player.SetAimRotation(Quaternion,Boolean) */
#define RVA_GET_AIM_START_POSITION   0x68210d0ULL /* Player.get_AimStartPostion() */
#define RVA_UPDATE_AIMING            0x68217c8ULL /* Player.UpdateAiming(...) optional hook */

#define RVA_CAMERA_GET_MAIN          0x9d1f0e8ULL /* Camera.get_main() */
#define RVA_CAMERA_WORLD_TO_SCREEN   0x9d1eb54ULL /* Camera.WorldToScreenPoint(Vector3) */
#define RVA_SCREEN_GET_WIDTH         0x9d2c704ULL /* Screen.get_width() */
#define RVA_SCREEN_GET_HEIGHT        0x9d2c744ULL /* Screen.get_height() */

#define RVA_COMPONENT_GET_TRANSFORM  0x9d72740ULL /* Component.get_transform() */
#define RVA_TRANSFORM_GET_POSITION   0x9d81404ULL /* Transform.get_position() */
#define RVA_COLLIDER_GET_BOUNDS      0x9de8674ULL /* Collider.get_bounds() */
#define RVA_QUATERNION_LOOK_ROTATION 0x9d66db8ULL /* Quaternion.LookRotation(Vector3) */

/* Extra verified RVAs for future extensions */
#define RVA_PHYSICS_RAYCAST_HIT      0x9ddca94ULL /* Physics.Raycast(Vector3,Vector3,out RaycastHit,Single) */
#define RVA_RAYCASTHIT_GET_COLLIDER  0x9de4fb8ULL /* RaycastHit.get_collider() */
#define RVA_ATTACKABLE_GET_IS_DEAD   0x6ab7e30ULL /* AttackableEntity.get_IsDead() */
#define RVA_IS_PLAYER_HEAD           0x77d3570ULL /* HitDetectColliderHelper.IsPlayerHead() */
#define RVA_GET_PLAYER_BY_ID         0x69f0b5cULL /* GameFacade.GetPlayerByIDIncludePendingReviveOrMatchAI */

/* Verified field offsets from dump.cs (value-type offsets include +0x8 boxed header) */
#define FIELD_ENTITY_CACHED_TRANSFORM   0x38U /* GCommon.Entity.m_CachedTransform */
#define FIELD_ATTACKABLE_IS_DEAD        0x50U /* AttackableEntity.AEPALDBECFK */
#define FIELD_ATTACKABLE_COLLIDER       0x54U /* AttackableEntity.Collider */
#define FIELD_HITDETECT_COLLIDER_TYPE   0x10U /* HitDetectColliderHelper.ColliderType (Head=1) */
#define FIELD_GAMEFACADE_MATCH_GAME     0x4U  /* GameFacade.static_fields: CurrentMatchGame */
#define FIELD_BOUNDS_CENTER_BOXED       0x8U
#define FIELD_VECTOR3_X_BOXED           0x8U

#endif /* KPM_ABI_H */
