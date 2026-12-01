/*
 * zidro_plugin.h - plugin ABI of Zidro, version 1.
 *
 * A plugin is a native library in Zidro's plugin folder that exports
 *
 *     const ZidroAdapterV1* zidro_plugin_entry(uint32_t host_api_version);
 *
 * and returns a table that stays valid while the library is loaded, or NULL if
 * it can't work with the host's API version.
 *
 * - Functions return ZIDRO_OK or a ZIDRO_ERR_* code. After an error,
 *   last_error() may return a UTF-8 message, valid until the next call on the
 *   same thread.
 * - read, write, regions and modules may be called from several threads at
 *   once: the scanner reads in parallel.
 * - Strings are UTF-8 and NUL-terminated. Strings passed to callbacks only need
 *   to live until the callback returns.
 * - Callbacks return 0 to continue, anything else to stop early.
 * - Only 64-bit targets are supported; addresses are uint64_t.
 *
 * SPDX-License-Identifier: MIT OR AGPL-3.0-only
 */
#ifndef ZIDRO_PLUGIN_H
#define ZIDRO_PLUGIN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZIDRO_PLUGIN_API_VERSION 1

#define ZIDRO_KIND_MEMORY_ADAPTER 1

#define ZIDRO_CAP_WRITE (1ull << 0)
#define ZIDRO_CAP_MODULES (1ull << 1)
#define ZIDRO_CAP_CHANGE_PROTECTION (1ull << 2)

#define ZIDRO_OK 0
#define ZIDRO_ERR_NOT_FOUND 1
#define ZIDRO_ERR_ACCESS 2
#define ZIDRO_ERR_ADDRESS 3
#define ZIDRO_ERR_UNSUPPORTED 4
#define ZIDRO_ERR_OTHER 5

#define ZIDRO_PROT_READ (1u << 0)
#define ZIDRO_PROT_WRITE (1u << 1)
#define ZIDRO_PROT_EXECUTE (1u << 2)

#define ZIDRO_REGION_IMAGE 0
#define ZIDRO_REGION_MAPPED 1
#define ZIDRO_REGION_PRIVATE 2

typedef struct {
    uint32_t pid;
    const char* name;
    const char* path; /* may be NULL */
} ZidroProcess;

typedef struct {
    uint64_t base;
    uint64_t size;
    uint32_t protection; /* ZIDRO_PROT_* */
    uint32_t kind;       /* ZIDRO_REGION_* */
} ZidroRegion;

typedef struct {
    uint64_t base;
    uint64_t size;
    const char* name;
    const char* path; /* may be NULL */
} ZidroModule;

typedef int (*ZidroProcessCb)(void* user, const ZidroProcess* process);
typedef int (*ZidroRegionCb)(void* user, const ZidroRegion* region);
typedef int (*ZidroModuleCb)(void* user, const ZidroModule* module);

typedef struct {
    uint32_t api_version; /* ZIDRO_PLUGIN_API_VERSION */
    uint32_t struct_size; /* sizeof(ZidroAdapterV1); later versions append fields */
    uint32_t kind;        /* ZIDRO_KIND_MEMORY_ADAPTER */
    uint32_t reserved;
    const char* name;
    const char* version;
    const char* description;
    uint64_t caps; /* ZIDRO_CAP_* */
    void* ctx;     /* passed back to list_processes, open and last_error */

    int (*list_processes)(void* ctx, ZidroProcessCb cb, void* user);
    int (*open)(void* ctx, uint32_t pid, void** handle);
    void (*close)(void* handle);
    /* Reads up to len bytes; *read is how many were read (a short read is fine). */
    int (*read)(void* handle, uint64_t addr, uint8_t* buf, size_t len, size_t* read);
    int (*write)(void* handle, uint64_t addr, const uint8_t* buf, size_t len, size_t* written);
    /* Committed, readable regions in ascending address order. */
    int (*regions)(void* handle, ZidroRegionCb cb, void* user);
    /* Loaded modules, the main executable first. */
    int (*modules)(void* handle, ZidroModuleCb cb, void* user);
    /* handle is NULL for errors from list_processes and open. May return NULL. */
    const char* (*last_error)(void* ctx, void* handle);
} ZidroAdapterV1;

#ifdef _WIN32
#define ZIDRO_EXPORT __declspec(dllexport)
#else
#define ZIDRO_EXPORT __attribute__((visibility("default")))
#endif

ZIDRO_EXPORT const ZidroAdapterV1* zidro_plugin_entry(uint32_t host_api_version);

#ifdef __cplusplus
}
#endif

#endif /* ZIDRO_PLUGIN_H */
