#ifndef UTILS_H
#define UTILS_H

#include <windows.h>

// Macros to export functions to the DLL
#define DLL_EXPORT __declspec(dllexport)

typedef struct {
    LPVOID *address_array;
    SIZE_T regionSize;
} MemoryRegion;

#ifdef __cplusplus
extern "C" {
#endif

DLL_EXPORT DWORD GetProcessIdByName(const char* processName);
DLL_EXPORT BOOL EnableDebugPrivilege();
DLL_EXPORT MemoryRegion scan_for_process(int target, DWORD pid);
DLL_EXPORT void FreeScannerMemory(MemoryRegion region);
DLL_EXPORT MemoryRegion scan_again_process(int target, DWORD pid, MemoryRegion previous_region);
DLL_EXPORT int write_value(LPVOID base_address, int value_to_write, DWORD pid);

#ifdef __cplusplus
}
#endif

#endif