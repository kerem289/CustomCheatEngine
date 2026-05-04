#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#define PAGE_READABLE_FLAGS (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)
#define PROCESS_VM_OPERATION (0x0008)
#define PROCESS_VM_READ (0x0010)
#define PROCESS_VM_WRITE (0x0020)

// gcc -shared -o engine.dll find_game_process.c scan_for_value.c write_memory.c -luser32 -ladvapi32
// gcc -shared -o engine.dll find_game_process.c scan_for_value.c -luser32 -ladvapi32

#include "utils.h"


int main(){

    const char* gameExe = "Notepad.exe";
    int target_value = 98765;
    DWORD pid = GetProcessIdByName(gameExe);

    if (pid != 0) {
        printf("Found %s! Process ID: %lu\n", gameExe, pid);
    } else {
        printf("Process %s not found.\n", gameExe);
        return 1;
    }

    int return_value = scan_for_process(target_value, pid);
    return 0;
}