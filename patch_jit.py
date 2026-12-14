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

def patch_codeman_libnx(path):
    new_src = r'''#include "config.h"
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <glib.h>
#include <mono/utils/mono-os-mutex.h>
#include <mono/utils/mono-tls.h>

#include "mono-logger-internals.h"
#include "mono-codeman-libnx.h"

#define NX_JIT_POOL_SIZE (64u * 1024u * 1024u)
#define NX_JIT_ALIGN     4096u

static mono_mutex_t g_jit_list_mutex;
static JitAreaNode* g_jit_list = NULL;
static JitAreaNode* g_jit_free_list = NULL;
static Jit g_pool_jit;
static bool g_pool_ready = false;
static size_t g_pool_used = 0;

static bool nx_jit_init_pool_locked(void)
{
    if (g_pool_ready)
        return true;

    Result rc = jitCreate(&g_pool_jit, NX_JIT_POOL_SIZE);
    if (R_FAILED(rc))
    {
        mono_trace_error(MONO_TRACE_DIAGNOSTICS, "jitCreate pool failed %x size=%x", rc, NX_JIT_POOL_SIZE);
        return false;
    }

    if (g_pool_jit.type != JitType_CodeMemory)
    {
        jitClose(&g_pool_jit);
        mono_trace_error(MONO_TRACE_DIAGNOSTICS, "jitCreate pool failed, unsupported type %d", g_pool_jit.type);
        return false;
    }

    g_pool_ready = true;
    g_pool_used = 0;
    mono_trace(G_LOG_LEVEL_DEBUG, MONO_TRACE_DIAGNOSTICS, "Created single JIT pool size=%lx rw=%p rx=%p",
        g_pool_jit.size, g_pool_jit.rw_addr, g_pool_jit.rx_addr);
    return true;
}

JitAreaNode* nx_jit_new(size_t size)
{
    if (size == 0)
        size = NX_JIT_ALIGN;
    size_t aligned = (size + (NX_JIT_ALIGN - 1)) & ~(size_t)(NX_JIT_ALIGN - 1);

    mono_os_mutex_lock(&g_jit_list_mutex);

    if (!nx_jit_init_pool_locked())
    {
        mono_os_mutex_unlock(&g_jit_list_mutex);
        return NULL;
    }

    /* Try recycling a freed slice of sufficient size first */
    JitAreaNode** pp = &g_jit_free_list;
    while (*pp)
    {
        JitAreaNode* cand = *pp;
        if (cand->nativeJit.size >= aligned)
        {
            *pp = cand->next;
            cand->next = g_jit_list;
            g_jit_list = cand;
            memset(cand->nativeJit.rw_addr, 0, cand->nativeJit.size);
            mono_os_mutex_unlock(&g_jit_list_mutex);
            return cand;
        }
        pp = &cand->next;
    }

    if (g_pool_used + aligned > g_pool_jit.size)
    {
        mono_os_mutex_unlock(&g_jit_list_mutex);
        mono_trace_error(MONO_TRACE_DIAGNOSTICS, "JIT pool exhausted used=%lx req=%lx max=%lx",
            g_pool_used, aligned, g_pool_jit.size);
        return NULL;
    }

    size_t off = g_pool_used;
    g_pool_used += aligned;

    JitAreaNode* area = g_new0(JitAreaNode, 1);
    area->nativeJit = g_pool_jit;
    area->nativeJit.size = aligned;
    area->nativeJit.rx_addr = (uint8_t*)g_pool_jit.rx_addr + off;
    area->nativeJit.rw_addr = (uint8_t*)g_pool_jit.rw_addr + off;
    area->next = g_jit_list;
    g_jit_list = area;

    mono_os_mutex_unlock(&g_jit_list_mutex);
    return area;
}

static void nxlogf(const char* format, ...)
{
    char buffer[512];
    va_list args;
    va_start(args, format);
    vsnprintf(buffer, sizeof(buffer), format, args);
    va_end(args);
    svcOutputDebugString(buffer, strlen(buffer));
}

void nx_jit_free(JitAreaNode* node)
{
    if (!node)
        return;

    mono_os_mutex_lock(&g_jit_list_mutex);
    if (g_jit_list == node)
        g_jit_list = node->next;
    else
    {
        JitAreaNode* prev = g_jit_list;
        while (prev && prev->next != node)
            prev = prev->next;
        if (prev)
            prev->next = node->next;
    }
    node->next = g_jit_free_list;
    g_jit_free_list = node;
    mono_os_mutex_unlock(&g_jit_list_mutex);
}

JitAreaNode* nx_jit_find_area(void* address, JIT_AREA_LOOKUP type, ptrdiff_t* offset)
{
    if (!address)
        return NULL;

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
    nxlogf("mono_nx_jit_force_dispose enter");
    if (g_pool_ready)
    {
        jitClose(&g_pool_jit);
        g_pool_ready = false;
    }
    g_jit_list = NULL;
    g_jit_free_list = NULL;
    nxlogf("mono_nx_jit_force_dispose finished");
}
'''
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(new_src)
    print("[OK] Patched mono-codeman-libnx.c (64MB single pool + armICacheInvalidate)")

def patch_mini_arm64(path):
    with open(path, "r", encoding="utf-8") as f:
        s = f.read()

    if "arm_patch_full_rx" in s:
        print("[OK] mini-arm64.c already patched")
        return

    # 1. Fix create_thunk (cfg == NULL branch): RW->RX lookup & enable_write_ex around emit_thunk
    old_ct_1 = """\t} else {
\t\tji = mini_jit_info_table_find (code);
\t\tg_assert (ji);
\t\tinfo = mono_jit_info_get_thunk_info (ji);
\t\tg_assert (info);

\t\tthunks = (guint8*)ji->code_start + info->thunks_offset;
\t\tthunks_size = info->thunks_size;

\t\torig_target = mono_arch_get_call_target (code + 4);"""

    new_ct_1 = """\t} else {
#ifdef TARGET_LIBNX
\t\tguint8 *code_rx = mono_codeman_find_exec_address (code, "create_thunk");
\t\tif (!code_rx)
\t\t\tcode_rx = code;
\t\tji = mini_jit_info_table_find (code_rx);
#else
\t\tji = mini_jit_info_table_find (code);
#endif
\t\tg_assert (ji);
\t\tinfo = mono_jit_info_get_thunk_info (ji);
\t\tg_assert (info);

\t\tthunks = (guint8*)ji->code_start + info->thunks_offset;
\t\tthunks_size = info->thunks_size;

#ifdef TARGET_LIBNX
\t\torig_target = mono_arch_get_call_target (code_rx + 4);
#else
\t\torig_target = mono_arch_get_call_target (code + 4);
#endif"""

    assert old_ct_1 in s, "mini-arm64.c create_thunk header pattern not found!"
    s = s.replace(old_ct_1, new_ct_1, 1)

    old_ct_2 = """\t\temit_thunk (target_thunk, target);

\t\tjit_mm_unlock (jit_mm);

\t\treturn target_thunk;"""

    new_ct_2 = """#ifdef TARGET_LIBNX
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

    # 2. Fix arm_patch_full: compute PC-relative disp using code_rx instead of code (RW)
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
\t\tbreak;"""

    new_apf = """static void
arm_patch_full (MonoCompile *cfg, guint8 *code, guint8 *target, int relocation)
{
#ifdef TARGET_LIBNX
\tguint8 *code_rx = mono_codeman_find_exec_address (code, "arm_patch_full_rx");
\tif (!code_rx)
\t\tcode_rx = code;
#else
\tguint8 *code_rx = code;
#endif
\tswitch (relocation) {
\tcase MONO_R_ARM64_B:
\t\ttarget = MINI_FTNPTR_TO_ADDR (target);
\t\tif (arm_is_bl_disp (code_rx, target)) {
\t\t\tarm_b (code, code + (target - code_rx));
\t\t} else {
\t\t\tgpointer thunk = create_thunk (cfg, code, target, relocation);
#ifdef TARGET_LIBNX
\t\t\tguint8 *thunk_rx = cfg ? mono_codeman_find_exec_address (thunk, "arm_patch_b_thunk") : (guint8 *)thunk;
\t\t\tif (!thunk_rx)
\t\t\t\tthunk_rx = (guint8 *)thunk;
\t\t\tg_assert (arm_is_bl_disp (code_rx, thunk_rx));
\t\t\tarm_b (code, code + (thunk_rx - code_rx));
#else
\t\t\tg_assert (arm_is_bl_disp (code, thunk));
\t\t\tarm_b (code, thunk);
#endif
\t\t}
\t\tbreak;"""

    assert old_apf in s, "mini-arm64.c arm_patch_full B pattern not found!"
    s = s.replace(old_apf, new_apf, 1)

    old_bl = """\tcase MONO_R_ARM64_BL:
\t\ttarget = MINI_FTNPTR_TO_ADDR (target);
\t\tif (arm_is_bl_disp (code, target)) {
\t\t\tarm_bl (code, target);
\t\t} else {
\t\t\tgpointer thunk;

\t\t\tthunk = create_thunk (cfg, code, target, relocation);
\t\t\tg_assert (arm_is_bl_disp (code, thunk));
\t\t\tarm_bl (code, thunk);
\t\t}
\t\tbreak;"""

    new_bl = """\tcase MONO_R_ARM64_BL:
\t\ttarget = MINI_FTNPTR_TO_ADDR (target);
\t\tif (arm_is_bl_disp (code_rx, target)) {
\t\t\tarm_bl (code, code + (target - code_rx));
\t\t} else {
\t\t\tgpointer thunk = create_thunk (cfg, code, target, relocation);
#ifdef TARGET_LIBNX
\t\t\tguint8 *thunk_rx = cfg ? mono_codeman_find_exec_address (thunk, "arm_patch_bl_thunk") : (guint8 *)thunk;
\t\t\tif (!thunk_rx)
\t\t\t\tthunk_rx = (guint8 *)thunk;
\t\t\tg_assert (arm_is_bl_disp (code_rx, thunk_rx));
\t\t\tarm_bl (code, code + (thunk_rx - code_rx));
#else
\t\t\tg_assert (arm_is_bl_disp (code, thunk));
\t\t\tarm_bl (code, thunk);
#endif
\t\t}
\t\tbreak;"""

    assert old_bl in s, "mini-arm64.c arm_patch_full BL pattern not found!"
    s = s.replace(old_bl, new_bl, 1)

    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)
    print("[OK] Patched mini-arm64.c (create_thunk + arm_patch_full RW/RX)")

def main():
    root = sys.argv[1]
    patch_mono_tls(os.path.join(root, "src/mono/mono/utils/mono-tls.c"))
    patch_codeman_libnx(os.path.join(root, "src/mono/mono/utils/mono-codeman-libnx.c"))
    patch_mini_arm64(os.path.join(root, "src/mono/mono/mini/mini-arm64.c"))

if __name__ == "__main__":
    main()