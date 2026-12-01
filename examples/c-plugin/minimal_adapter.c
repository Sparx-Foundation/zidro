/*
 * A minimal Zidro plugin in C: one fake process whose memory is a static
 * buffer. Build:
 *   Windows (MSVC):  cl /LD /I ../../crates/zidro-plugin-api/include minimal_adapter.c
 *   Linux:           cc -shared -fPIC -I ../../crates/zidro-plugin-api/include -o minimal_adapter.so minimal_adapter.c
 * and copy the library into Zidro's plugins folder.
 *
 * SPDX-License-Identifier: MIT
 */
#include <string.h>

#include "zidro_plugin.h"

#define BASE 0x10000000ull

static uint8_t memory[4096] = "Hello from a C plugin";
static const char* error = NULL;

static int list_processes(void* ctx, ZidroProcessCb cb, void* user) {
    (void)ctx;
    ZidroProcess p = {42, "c-example", NULL};
    cb(user, &p);
    return ZIDRO_OK;
}

static int open_process(void* ctx, uint32_t pid, void** handle) {
    (void)ctx;
    if (pid != 42) {
        error = "no such process";
        return ZIDRO_ERR_NOT_FOUND;
    }
    *handle = memory;
    return ZIDRO_OK;
}

static void close_process(void* handle) { (void)handle; }

static int read_memory(void* handle, uint64_t addr, uint8_t* buf, size_t len, size_t* read) {
    (void)handle;
    if (addr < BASE || addr >= BASE + sizeof memory) return ZIDRO_ERR_ADDRESS;
    size_t off = (size_t)(addr - BASE);
    size_t n = len < sizeof memory - off ? len : sizeof memory - off;
    memcpy(buf, memory + off, n);
    *read = n;
    return ZIDRO_OK;
}

static int write_memory(void* handle, uint64_t addr, const uint8_t* buf, size_t len, size_t* written) {
    (void)handle;
    if (addr < BASE || addr >= BASE + sizeof memory) return ZIDRO_ERR_ADDRESS;
    size_t off = (size_t)(addr - BASE);
    size_t n = len < sizeof memory - off ? len : sizeof memory - off;
    memcpy(memory + off, buf, n);
    *written = n;
    return ZIDRO_OK;
}

static int regions(void* handle, ZidroRegionCb cb, void* user) {
    (void)handle;
    ZidroRegion r = {BASE, sizeof memory, ZIDRO_PROT_READ | ZIDRO_PROT_WRITE, ZIDRO_REGION_PRIVATE};
    cb(user, &r);
    return ZIDRO_OK;
}

static int modules(void* handle, ZidroModuleCb cb, void* user) {
    (void)handle;
    (void)cb;
    (void)user;
    return ZIDRO_OK;
}

static const char* last_error(void* ctx, void* handle) {
    (void)ctx;
    (void)handle;
    return error;
}

static const ZidroAdapterV1 table = {
    ZIDRO_PLUGIN_API_VERSION,
    sizeof(ZidroAdapterV1),
    ZIDRO_KIND_MEMORY_ADAPTER,
    0,
    "c-example",
    "1.0.0",
    "Minimal adapter written in C",
    ZIDRO_CAP_WRITE,
    NULL,
    list_processes,
    open_process,
    close_process,
    read_memory,
    write_memory,
    regions,
    modules,
    last_error,
};

ZIDRO_EXPORT const ZidroAdapterV1* zidro_plugin_entry(uint32_t host_api_version) {
    return host_api_version >= 1 ? &table : NULL;
}
