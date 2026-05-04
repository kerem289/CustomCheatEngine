#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#define PAGE_READABLE_FLAGS (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)
#define PROCESS_VM_OPERATION (0x0008)
#define PROCESS_VM_READ (0x0010)
#define PROCESS_VM_WRITE (0x0020)
#include "utils.h"

DLL_EXPORT BOOL EnableDebugPrivilege() {
    HANDLE hToken;
    TOKEN_PRIVILEGES tp;
    LUID luid;

    // Open the token for the current process
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        printf("OpenProcessToken failed: %lu\n", GetLastError());
        return FALSE;
    }

    // Lookup the LUID for SeDebugPrivilege
    if (!LookupPrivilegeValue(NULL, SE_DEBUG_NAME, &luid)) {
        printf("LookupPrivilegeValue failed: %lu\n", GetLastError());
        CloseHandle(hToken);
        return FALSE;
    }

    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    // Enable the privilege
    if (!AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), (PTOKEN_PRIVILEGES)NULL, (PDWORD)NULL)) {
        printf("AdjustTokenPrivileges failed: %lu\n", GetLastError());
        CloseHandle(hToken);
        return FALSE;
    }

    if (GetLastError() == ERROR_NOT_ALL_ASSIGNED) {
        printf("Token does not have the SeDebugPrivilege\n");
        CloseHandle(hToken);
        return FALSE;
    }

    CloseHandle(hToken);
    return TRUE;
}

DLL_EXPORT MemoryRegion scan_for_process(int target, DWORD pid) {
    MemoryRegion region = {0};

    if (EnableDebugPrivilege()) {
        printf("SeDebugPrivilege enabled successfully.\n");
        // Your code to open processes (e.g., OpenProcess)
    } else {
        printf("Failed to enable SeDebugPrivilege.\n");
    }
    //ShellExecute(NULL, "runas", "main.exe", NULL, NULL, SW_SHOWNORMAL);

    /*
    PROCESSENTRY32 pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32);

    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) {
        printf("Failed to create snapshot\n");
        return 1;
    }

    if (Process32First(hSnapshot, &pe32)) {
        do {
            printf("PID: %u\tName: %ws\n",
                   pe32.th32ProcessID,
                   pe32.szExeFile);
        } while (Process32Next(hSnapshot, &pe32));
    }

    CloseHandle(hSnapshot);
    return 1;
    */


    /*
    typedef struct _MEMORY_BASIC_INFORMATION {
        PVOID  BaseAddress;       // Base address of region
        PVOID  AllocationBase;    // Base address of allocation
        DWORD  AllocationProtect; // Initial protection
        WORD   PartitionId;       // Partition ID (Windows 10+)
        SIZE_T RegionSize;        // Size of region in bytes
        DWORD  State;             // State (MEM_COMMIT, MEM_FREE, etc.)
        DWORD  Protect;           // Access protection
        DWORD  Type;              // <--- This is what you asked for
    } MEMORY_BASIC_INFORMATION, *PMEMORY_BASIC_INFORMATION;
     */


    // read memory
    // DWORD pid = 16460;
    //LPCVOID address = (LPCVOID)0x00400000;
    //char buffer[1024];

    MEMORY_BASIC_INFORMATION mbi = {0};
    SYSTEM_INFO si;

    GetSystemInfo(&si);
    LPBYTE addr = (LPBYTE)si.lpMinimumApplicationAddress;
    // printf("Starting address: %d\n", *addr);
    HANDLE hProcess = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid); // open specific process id

    if (hProcess == NULL) {
        printf("OpenProcess failed. Error: %lu\n", GetLastError());
        CloseHandle(hProcess);
        return region;
    }

    printf("entering loop!\n");
    //printf("PID: %lu\n", pid);
    //printf("Starting addr: 0x%p\n", addr);
    // CloseHandle(hProcess);
    //return 0;
        //printf("first in\n");
    SIZE_T queryResult = 0;
    //queryResult = VirtualQueryEx(hProcess, addr, &mbi, sizeof(mbi));
    //printf("First VirtualQueryEx returned: %zu, error: %lu\n", queryResult, GetLastError());
    int address_capacity = 100; // initial capacity for addresses array
    LPVOID *addresses = malloc(sizeof(LPVOID) * address_capacity); // allocate memory for 100 addresses default
    int address_count = 0;

    if (addresses == NULL) {
        printf("Error allocating memory for addresses array\n");
        CloseHandle(hProcess);
        return region;
    }
    
    while((queryResult = VirtualQueryEx(hProcess, addr, &mbi, sizeof(mbi))) > 0){ // get mbi (see above)
        //printf("PLEASE WORK\n");
        /*
        DWORD protect = mbi.Protect;
        mbi.State == MEM_COMMIT && 
        !(protect & PAGE_GUARD) && 
        !(protect & PAGE_NOACCESS
        
        */
        if(mbi.State == MEM_COMMIT && (mbi.Protect & PAGE_READABLE_FLAGS)){
            // pointer???
            LPBYTE buffer = (LPBYTE)malloc(mbi.RegionSize); // size of same type like read only until it becomes execute only
            if(buffer == NULL){
                CloseHandle(hProcess);
                printf("error allocating buffer");
                free(addresses);
                return region;
            }
            SIZE_T bytesRead;
            
            if (ReadProcessMemory(hProcess, addr, buffer, mbi.RegionSize, &bytesRead)) { // read from addr in total mbi.RegionSize and write into buffer
                for (SIZE_T i = 0; i < bytesRead - sizeof(int); i++) { // loop total read - sizeof(int)
                    if (*(int*)(buffer + i) == target) { // look at buffer+i memory address, cast it into int *, then access the value
                        // printf("Found at: 0x%p\n", addr + i);
                        if (address_count >= address_capacity) {
                            LPVOID *temp = realloc(addresses, address_capacity * sizeof(LPVOID) * 2);
                            if (temp == NULL) {
                                printf("Error reallocating memory for addresses array\n");
                                CloseHandle(hProcess);
                                free(buffer);
                                free(addresses);
                                return region;
                            }
                            addresses = temp;
                            address_capacity *= 2; // double the capacity
                        }
                        addresses[address_count] = (LPVOID)(addr + i);
                        address_count++;
                    }
                }
            }
            free(buffer);
        }
        addr += mbi.RegionSize; // reach the next block
        //printf("inside while loop\n");
    }

    region.address_array = addresses;
    region.regionSize = address_count;

    printf("exiting\n");
    CloseHandle(hProcess);

    return region;
    

    /*

    if (ReadProcessMemory(hProcess, address, &buffer, sizeof(buffer), &bytesRead)) {
        printf("Byte: %zu\n", bytesRead);

        for (SIZE_T i = 0; i < bytesRead; i++) {
            printf("%02X ", (unsigned char)buffer[i]);
        }
        printf("\n");

    } else {
        printf("ReadProcessMemory failed. Error: %lu\n", GetLastError());
    }

    CloseHandle(hProcess);
    */
}

DLL_EXPORT void FreeScannerMemory(MemoryRegion region) {
    if (region.address_array != NULL) {
        free(region.address_array);
    }
}

DLL_EXPORT MemoryRegion scan_again_process(int target, DWORD pid, MemoryRegion previous_region) {
    MemoryRegion new_region = {0};
    int address_count = 0;
    int max_capacity = previous_region.regionSize/4+1;
    MEMORY_BASIC_INFORMATION mbi = {0};
    SYSTEM_INFO si;
    

    HANDLE hProcess = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid); // open specific process id

    if (hProcess == NULL) {
        printf("OpenProcess failed. Error: %lu\n", GetLastError());
        CloseHandle(hProcess);
        return new_region;
    }
    LPVOID *addresses= malloc(sizeof(LPVOID) * max_capacity);
    for(int i = 0; i < previous_region.regionSize; i++){
        LPVOID buffer = malloc(20); // normally sizeof(int)
        if(buffer == NULL){
            printf("error allocating buffer");
            CloseHandle(hProcess);
            return new_region;
        }
        SIZE_T bytes_read;
        if(ReadProcessMemory(hProcess, previous_region.address_array[i], buffer, sizeof(int), &bytes_read)){
            if(*(int*)buffer == target){
                // keep the address
                if(address_count >= max_capacity){
                    LPVOID *temp = realloc(addresses, sizeof(LPVOID) * max_capacity * 2);
                    if(temp == NULL){
                        printf("error reallocating memory for addresses array");
                        CloseHandle(hProcess);
                        free(buffer);
                        free(addresses);
                        return new_region;
                    }
                    addresses = temp;
                    max_capacity *= 2;
                }
                addresses[address_count] = previous_region.address_array[i];
                address_count++;
            }
        }
        free(buffer);
    }
    if(address_count == 1){
        printf("Found The Address\n");
    }
    new_region.address_array = addresses;
    new_region.regionSize = address_count;
    FreeScannerMemory(previous_region);
    return new_region;
}
