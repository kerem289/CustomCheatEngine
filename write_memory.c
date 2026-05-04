#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include "utils.h"

// Ensure you have these defined if they aren't in your headers
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION (0x0008)
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE (0x0020)
#endif

DLL_EXPORT int write_value(LPVOID base_address, int value_to_write, DWORD pid){

    // 1. Add PROCESS_VM_WRITE and PROCESS_VM_OPERATION to the requested rights
    HANDLE hProcess = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid);
    
    if (hProcess == NULL) {
        printf("OpenProcess failed. Error: %lu\n", GetLastError());
        return 1;
    }

    SIZE_T bytesWritten;
    
    // 2. Pass the address of value_to_write directly (no need for malloc)
    if (!WriteProcessMemory(hProcess, base_address, &value_to_write, sizeof(int), &bytesWritten)) {
        printf("WriteProcessMemory failed. Error: %lu\n", GetLastError());
        CloseHandle(hProcess);
        return 1;
    }
    
    CloseHandle(hProcess);
    return 0; // Success
}
// Hill Climb Racing

// https://hakita.itch.io/ultrakill-prelude
// https://badpiggy.itch.io/red-handed
// https://trueworldstudios.itch.io/alteredblood
// 