#!/usr/bin/env python3
import os
import sys

def patch_mono_tls(path):
    with open(path, "r", encoding="utf-8") as f:
        s = f.read()
    target = "\t\t\tvoid* value = tls->items[i];\n\t\t\ttls->items[i] = NULL;\n\t\t\ttls->bitmap &= ~KEY(i);\n\t\t\tg_destructors[i](value);"
    repl   = "\t\t\tvoid* value = tls->items[i];\n\t\t\ttls->items[i] = NULL;\n\t\t\ttls->bitmap &= ~KEY(i);\n\t\t\tif (!value)\n\t\t\t\tcontinue;\n\t\t\tg_destructors[i](value);"
    if "if (!value)" in s:
        print("[OK] mono-tls.c already patched")
        return
    assert target in s, "mono-tls.c pattern not found!"
    s = s.replace(target, repl, 1)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)
    print("[OK] Patched mono-tls.c (null TLS destructor guard)")

def patch_codeman_libnx(root):
    path = os.path.join(root, "src", "mono", "mono", "utils", "mono-codeman-libnx.c")
    code = r'''#include "config.h"
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <glib.h>
#include <mono/utils/mono-os-mutex.h>
#include <mono/utils/mono-tls.h>

#include "mono-logger-internals.h"
#include "mono-codeman-libnx.h"

#define NX_JIT_POOL_SIZE (64 * 1024 * 1024)
#define NX_JIT_ALIGN 0x1000

static mono_mutex_t g_jit_list_mutex;
static bool g_jit_mutex_init = false;
static Jit g_pool_jit;
static bool g_pool_ready = false;
static size_t g_pool_offset = 0;

static JitAreaNode* g_jit_list = NULL;
static JitAreaNode* g_jit_free_list = NULL;

static void ensure_jit_init(void)
{
    if (!g_jit_mutex_init)
    {
        mono_os_mutex_init(&g_jit_list_mutex);
        g_jit_mutex_init = true;
    }
}

JitAreaNode* nx_jit_new(size_t size)
{
    ensure_jit_init();
    size = (size + NX_JIT_ALIGN - 1) & ~(size_t)(NX_JIT_ALIGN - 1);
    if (size == 0)
        size = NX_JIT_ALIGN;

    mono_os_mutex_lock(&g_jit_list_mutex);

    if (!g_pool_ready)
    {
        Result rc = jitCreate(&g_pool_jit, NX_JIT_POOL_SIZE);
        if (R_FAILED(rc))
        {
            mono_os_mutex_unlock(&g_jit_list_mutex);
            mono_trace_error(MONO_TRACE_DIAGNOSTICS, "jitCreate pool failed %x size=%lx", rc, (unsigned long)NX_JIT_POOL_SIZE);
            return NULL;
        }
        g_pool_ready = true;
        g_pool_offset = 0;
        mono_trace_error(MONO_TRACE_DIAGNOSTICS, "Created single JIT pool size=%lx rw=%p rx=%p",
            (unsigned long)g_pool_jit.size, g_pool_jit.rw_addr, g_pool_jit.rx_addr);
    }

    JitAreaNode* prev_free = NULL;
    JitAreaNode* cur_free = g_jit_free_list;
    while (cur_free)
    {
        if (cur_free->nativeJit.size >= size)
        {
            if (prev_free)
                prev_free->next = cur_free->next;
            else
                g_jit_free_list = cur_free->next;

            cur_free->next = g_jit_list;
            g_jit_list = cur_free;
            mono_os_mutex_unlock(&g_jit_list_mutex);
            return cur_free;
        }
        prev_free = cur_free;
        cur_free = cur_free->next;
    }

    if (g_pool_offset + size > g_pool_jit.size)
    {
        mono_os_mutex_unlock(&g_jit_list_mutex);
        mono_trace_error(MONO_TRACE_DIAGNOSTICS, "JIT pool exhausted used=%lx req=%lx max=%lx",
            (unsigned long)g_pool_offset, (unsigned long)size, (unsigned long)g_pool_jit.size);
        return NULL;
    }

    JitAreaNode* node = (JitAreaNode*)calloc(1, sizeof(JitAreaNode));
    if (!node)
    {
        mono_os_mutex_unlock(&g_jit_list_mutex);
        return NULL;
    }

    node->nativeJit = g_pool_jit;
    node->nativeJit.size = size;
    node->nativeJit.rw_addr = (uint8_t*)g_pool_jit.rw_addr + g_pool_offset;
    node->nativeJit.rx_addr = (uint8_t*)g_pool_jit.rx_addr + g_pool_offset;
    g_pool_offset += size;

    node->next = g_jit_list;
    g_jit_list = node;

    mono_os_mutex_unlock(&g_jit_list_mutex);
    return node;
}

void nx_jit_free(JitAreaNode* node)
{
    if (!node)
        return;

    ensure_jit_init();
    mono_os_mutex_lock(&g_jit_list_mutex);
    JitAreaNode* prev = NULL;
    JitAreaNode* cur = g_jit_list;
    while (cur && cur != node)
    {
        prev = cur;
        cur = cur->next;
    }
    if (cur == node)
    {
        if (!prev)
            g_jit_list = node->next;
        else
            prev->next = node->next;
    }
    node->next = g_jit_free_list;
    g_jit_free_list = node;
    mono_os_mutex_unlock(&g_jit_list_mutex);
}

void* nx_jit_rw_to_rx(const void* address)
{
    if (g_pool_ready && address)
    {
        intptr_t addr = (intptr_t)address;
        intptr_t rw = (intptr_t)g_pool_jit.rw_addr;
        if (addr >= rw && addr < rw + (intptr_t)g_pool_jit.size)
            return (void*)((intptr_t)g_pool_jit.rx_addr + (addr - rw));
    }
    return (void*)address;
}

JitAreaNode* nx_jit_find_area(void* address, JIT_AREA_LOOKUP type, ptrdiff_t* offset)
{
    if (!address)
        return NULL;

    ensure_jit_init();
    JitAreaNode* node = NULL;
    mono_os_mutex_lock(&g_jit_list_mutex);

    if (g_pool_ready)
    {
        intptr_t addr = (intptr_t)address;
        bool in_rx = (addr >= (intptr_t)g_pool_jit.rx_addr && addr < (intptr_t)g_pool_jit.rx_addr + (intptr_t)g_pool_jit.size);
        bool in_rw = (addr >= (intptr_t)g_pool_jit.rw_addr && addr < (intptr_t)g_pool_jit.rw_addr + (intptr_t)g_pool_jit.size);
        if (!((type == JIT_AREA_LOOKUP_BY_RX && in_rx) || (type == JIT_AREA_LOOKUP_BY_RW && in_rw) || (type == JIT_AREA_LOOKUP_ANY && (in_rx || in_rw))))
        {
            mono_os_mutex_unlock(&g_jit_list_mutex);
            return NULL;
        }
    }

    for (node = g_jit_list; node; node = node->next)
    {
        if (type == JIT_AREA_LOOKUP_BY_RX || type == JIT_AREA_LOOKUP_ANY)
        {
            intptr_t start = (intptr_t)node->nativeJit.rx_addr;
            intptr_t end = start + (intptr_t)node->nativeJit.size;
            intptr_t addr = (intptr_t)address;
            if (addr >= start && addr < end)
            {
                if (offset) *offset = addr - start;
                break;
            }
        }

        if (type == JIT_AREA_LOOKUP_BY_RW || type == JIT_AREA_LOOKUP_ANY)
        {
            intptr_t start = (intptr_t)node->nativeJit.rw_addr;
            intptr_t end = start + (intptr_t)node->nativeJit.size;
            intptr_t addr = (intptr_t)address;
            if (addr >= start && addr < end)
            {
                if (offset) *offset = addr - start;
                break;
            }
        }
    }

    mono_os_mutex_unlock(&g_jit_list_mutex);
    return node;
}

void nx_jit_flush_cache(JitAreaNode* node)
{
    if (!node)
        return;
    armDCacheFlush(node->nativeJit.rw_addr, node->nativeJit.size);
    armICacheInvalidate(node->nativeJit.rx_addr, node->nativeJit.size);
}

void nx_jit_flush_cache_by_address(void* address)
{
    JitAreaNode* node = nx_jit_find_area(address, JIT_AREA_LOOKUP_ANY, NULL);
    if (!node)
        return;
    nx_jit_flush_cache(node);
}

void mono_nx_jit_force_dispose(void)
{
    if (g_pool_ready)
    {
        jitClose(&g_pool_jit);
        g_pool_ready = false;
    }
    g_jit_list = NULL;
    g_jit_free_list = NULL;
}
'''
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(code)
    print("[OK] Patched mono-codeman-libnx.c (64MB single pool + nx_jit_rw_to_rx + armICacheInvalidate)")

def patch_mini_arm64(root):
    path = os.path.join(root, "src", "mono", "mono", "mini", "mini-arm64.c")
    with open(path, "r", encoding="utf-8") as f:
        s = f.read()

    if "nx_jit_rw_to_rx" in s:
        print("[OK] mini-arm64.c already patched")
        return

    old_ct_1 = """\t} else {
\t\tji = mini_jit_info_table_find (code);
\t\tg_assert (ji);
\t\tinfo = mono_jit_info_get_thunk_info (ji);
\t\tg_assert (info);

\t\tthunks = (guint8*)ji->code_start + info->thunks_offset;
\t\tthunks_size = info->thunks_size;

\t\torig_target = mono_arch_get_call_target (code + 4);"""

    new_ct_1 = """\t} else {
#if defined(HOST_LIBNX) && defined(TARGET_LIBNX)
\t\textern void* nx_jit_rw_to_rx (const void *address);
\t\tguint8 *code_rx = (guint8 *)nx_jit_rw_to_rx (code);
\t\ttarget = (guint8 *)nx_jit_rw_to_rx (target);
\t\tji = mini_jit_info_table_find (code_rx);
#else
\t\tji = mini_jit_info_table_find (code);
#endif
\t\tg_assert (ji);
\t\tinfo = mono_jit_info_get_thunk_info (ji);
\t\tg_assert (info);

\t\tthunks = (guint8*)ji->code_start + info->thunks_offset;
\t\tthunks_size = info->thunks_size;

#if defined(HOST_LIBNX) && defined(TARGET_LIBNX)
\t\torig_target = mono_arch_get_call_target (code_rx + 4);
#else
\t\torig_target = mono_arch_get_call_target (code + 4);
#endif"""

    assert old_ct_1 in s, "mini-arm64.c create_thunk cfg==NULL pattern not found!"
    s = s.replace(old_ct_1, new_ct_1, 1)

    old_ct_2 = """\t\temit_thunk (target_thunk, target);

\t\tjit_mm_unlock (jit_mm);

\t\treturn target_thunk;"""

    new_ct_2 = """#if defined(HOST_LIBNX) && defined(TARGET_LIBNX)
\t\t{
\t\t\tguint8 *thunk_rw = mono_codeman_enable_write_ex (target_thunk, "create_thunk_emit");
\t\t\temit_thunk (thunk_rw, target);
\t\t\tmono_codeman_disable_write_ex (thunk_rw, "create_thunk_emit");
\t\t}
#else
\t\temit_thunk (target_thunk, target);
#endif

\t\tjit_mm_unlock (jit_mm);

\t\treturn target_thunk;"""

    assert old_ct_2 in s, "mini-arm64.c create_thunk emit_thunk pattern not found!"
    s = s.replace(old_ct_2, new_ct_2, 1)

    old_apf = """static void
arm_patch_full (MonoCompile *cfg, guint8 *code, guint8 *target, int relocation)
{
\tswitch (relocation) {
\tcase MONO_R_ARM64_B:
\t\ttarget = MINI_FTNPTR_TO_ADDR (target);
\t\tif (arm_is_bl_disp (code, target)) {
\t\t\tarm_b (code, target);
\t\t} else {
\t\t\tgpointer thunk;

\t\t\tthunk = create_thunk (cfg, code, target, relocation);
\t\t\tg_assert (arm_is_bl_disp (code, thunk));
\t\t\tarm_b (code, thunk);
\t\t}
\t\tbreak;
\tcase MONO_R_ARM64_BCC: {
\t\tint cond;

\t\tcond = arm_get_bcc_cond (code);
\t\tarm_bcc (code, cond, target);
\t\tbreak;
\t}
\tcase MONO_R_ARM64_CBZ:
\t\tarm_set_cbz_target (code, target);
\t\tbreak;
\tcase MONO_R_ARM64_IMM: {
\t\tguint64 imm = (guint64)target;
\t\tint dreg;

\t\t/* emit_imm64_template () */
\t\tdreg = arm_get_movzx_rd (code);
\t\tarm_movzx (code, dreg, imm & 0xffff, 0);
\t\tarm_movkx (code, dreg, (imm >> 16) & 0xffff, 16);
\t\tarm_movkx (code, dreg, (imm >> 32) & 0xffff, 32);
\t\tarm_movkx (code, dreg, (imm >> 48) & 0xffff, 48);
\t\tbreak;
\t}
\tcase MONO_R_ARM64_BL:
\t\ttarget = MINI_FTNPTR_TO_ADDR (target);
\t\tif (arm_is_bl_disp (code, target)) {
\t\t\tarm_bl (code, target);
\t\t} else {
\t\t\tgpointer thunk;

\t\t\tthunk = create_thunk (cfg, code, target, relocation);
\t\t\tg_assert (arm_is_bl_disp (code, thunk));
\t\t\tarm_bl (code, thunk);
\t\t}
\t\tbreak;
\tdefault:
\t\tg_assert_not_reached ();
\t}
}"""

    new_apf = """static void
arm_patch_full (MonoCompile *cfg, guint8 *code, guint8 *target, int relocation)
{
#if defined(HOST_LIBNX) && defined(TARGET_LIBNX)
\textern void* nx_jit_rw_to_rx (const void *address);
\tguint8 *code_rx = (guint8 *)nx_jit_rw_to_rx (code);
\tguint8 *target_rx = (guint8 *)nx_jit_rw_to_rx (target);
#else
\tguint8 *code_rx = code;
\tguint8 *target_rx = target;
#endif
\tswitch (relocation) {
\tcase MONO_R_ARM64_B:
\t\ttarget_rx = MINI_FTNPTR_TO_ADDR (target_rx);
\t\tif (arm_is_bl_disp (code_rx, target_rx)) {
\t\t\tarm_b (code, code + (target_rx - code_rx));
\t\t} else {
\t\t\tgpointer thunk = create_thunk (cfg, code, target_rx, relocation);
#if defined(HOST_LIBNX) && defined(TARGET_LIBNX)
\t\t\tguint8 *thunk_rx = (guint8 *)nx_jit_rw_to_rx (thunk);
\t\t\tg_assert (arm_is_bl_disp (code_rx, thunk_rx));
\t\t\tarm_b (code, code + (thunk_rx - code_rx));
#else
\t\t\tg_assert (arm_is_bl_disp (code, thunk));
\t\t\tarm_b (code, thunk);
#endif
\t\t}
\t\tbreak;
\tcase MONO_R_ARM64_BCC: {
\t\tint cond;

\t\tcond = arm_get_bcc_cond (code);
\t\tarm_bcc (code, cond, code + (target_rx - code_rx));
\t\tbreak;
\t}
\tcase MONO_R_ARM64_CBZ:
\t\tarm_set_cbz_target (code, code + (target_rx - code_rx));
\t\tbreak;
\tcase MONO_R_ARM64_IMM: {
\t\tguint64 imm = (guint64)target_rx;
\t\tint dreg;

\t\t/* emit_imm64_template () */
\t\tdreg = arm_get_movzx_rd (code);
\t\tarm_movzx (code, dreg, imm & 0xffff, 0);
\t\tarm_movkx (code, dreg, (imm >> 16) & 0xffff, 16);
\t\tarm_movkx (code, dreg, (imm >> 32) & 0xffff, 32);
\t\tarm_movkx (code, dreg, (imm >> 48) & 0xffff, 48);
\t\tbreak;
\t}
\tcase MONO_R_ARM64_BL:
\t\ttarget_rx = MINI_FTNPTR_TO_ADDR (target_rx);
\t\tif (arm_is_bl_disp (code_rx, target_rx)) {
\t\t\tarm_bl (code, code + (target_rx - code_rx));
\t\t} else {
\t\t\tgpointer thunk = create_thunk (cfg, code, target_rx, relocation);
#if defined(HOST_LIBNX) && defined(TARGET_LIBNX)
\t\t\tguint8 *thunk_rx = (guint8 *)nx_jit_rw_to_rx (thunk);
\t\t\tg_assert (arm_is_bl_disp (code_rx, thunk_rx));
\t\t\tarm_bl (code, code + (thunk_rx - code_rx));
#else
\t\t\tg_assert (arm_is_bl_disp (code, thunk));
\t\t\tarm_bl (code, thunk);
#endif
\t\t}
\t\tbreak;
\tdefault:
\t\tg_assert_not_reached ();
\t}
}"""

    assert old_apf in s, "mini-arm64.c arm_patch_full pattern not found!"
    s = s.replace(old_apf, new_apf, 1)

    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)
    print("[OK] Patched mini-arm64.c (create_thunk + arm_patch_full v2 RW/RX)")

def patch_mini_c(root):
    path = os.path.join(root, "src", "mono", "mono", "mini", "mini.c")
    with open(path, "r", encoding="utf-8") as f:
        s = f.read()

    if "postprocess_switch_table" in s:
        print("[OK] mini.c already patched")
        return

    old = """\t\t\tfor (i = 0; i < patch_info->data.table->table_size; i++) {
\t\t\t\t/* Might be NULL if the switch is eliminated */
\t\t\t\tif (patch_info->data.table->table [i]) {
\t\t\t\t\tg_assert (patch_info->data.table->table [i]->native_offset);
\t\t\t\t\ttable [i] = GINT_TO_POINTER (patch_info->data.table->table [i]->native_offset);
\t\t\t\t} else {
\t\t\t\t\ttable [i] = NULL;
\t\t\t\t}
\t\t\t}
\t\t\tpatch_info->data.table->table = (MonoBasicBlock**)table;"""

    new = """\t\t\ttable = (gpointer *)mono_codeman_enable_write_ex (table, "postprocess_switch_table");
\t\t\tfor (i = 0; i < patch_info->data.table->table_size; i++) {
\t\t\t\t/* Might be NULL if the switch is eliminated */
\t\t\t\tif (patch_info->data.table->table [i]) {
\t\t\t\t\tg_assert (patch_info->data.table->table [i]->native_offset);
\t\t\t\t\ttable [i] = GINT_TO_POINTER (patch_info->data.table->table [i]->native_offset);
\t\t\t\t} else {
\t\t\t\t\ttable [i] = NULL;
\t\t\t\t}
\t\t\t}
\t\t\ttable = (gpointer *)mono_codeman_disable_write_ex (table, "postprocess_switch_table");
\t\t\tpatch_info->data.table->table = (MonoBasicBlock**)table;"""

    assert old in s, "mini.c MONO_PATCH_INFO_SWITCH pattern not found!"
    s = s.replace(old, new, 1)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)
    print("[OK] Patched mini.c (MONO_PATCH_INFO_SWITCH enable_write_ex)")

def patch_mini_runtime_c(root):
    path = os.path.join(root, "src", "mono", "mono", "mini", "mini-runtime.c")
    with open(path, "r", encoding="utf-8") as f:
        s = f.read()

    if "switch_jump_table_rx" in s:
        print("[OK] mini-runtime.c already patched")
        return

    old = """\t\tjump_table = (gpointer*)mono_codeman_enable_write_ex (jump_table, G_STRLOC);
\t\tfor (i = 0; i < patch_info->data.table->table_size; i++) {
\t\t\tjump_table [i] = code + GPOINTER_TO_INT (patch_info->data.table->table [i]);
\t\t}
\t\tjump_table = (gpointer*)mono_codeman_disable_write_ex (jump_table, G_STRLOC);"""

    new = """\t\tjump_table = (gpointer*)mono_codeman_enable_write_ex (jump_table, "switch_jump_table_rx");
#if defined(HOST_LIBNX) && defined(TARGET_LIBNX)
\t\t{
\t\t\textern void* nx_jit_rw_to_rx (const void *address);
\t\t\tguint8 *code_rx = (guint8 *)nx_jit_rw_to_rx (code);
\t\t\tfor (i = 0; i < patch_info->data.table->table_size; i++) {
\t\t\t\tjump_table [i] = code_rx + GPOINTER_TO_INT (patch_info->data.table->table [i]);
\t\t\t}
\t\t}
#else
\t\tfor (i = 0; i < patch_info->data.table->table_size; i++) {
\t\t\tjump_table [i] = code + GPOINTER_TO_INT (patch_info->data.table->table [i]);
\t\t}
#endif
\t\tjump_table = (gpointer*)mono_codeman_disable_write_ex (jump_table, "switch_jump_table_rx");"""

    assert old in s, "mini-runtime.c MONO_PATCH_INFO_SWITCH pattern not found!"
    s = s.replace(old, new, 1)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)
    print("[OK] Patched mini-runtime.c (MONO_PATCH_INFO_SWITCH code_rx)")

if __name__ == "__main__":
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    patch_mono_tls(os.path.join(root, "src", "mono", "mono", "utils", "mono-tls.c"))
    patch_codeman_libnx(root)
    patch_mini_arm64(root)
    patch_mini_c(root)
    patch_mini_runtime_c(root)