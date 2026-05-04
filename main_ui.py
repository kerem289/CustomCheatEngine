import tkinter as tk
import ctypes
from ctypes import wintypes
import threading
import atexit

IntPtrPtr = ctypes.POINTER(ctypes.POINTER(ctypes.c_int))
LpvoidPtr = ctypes.POINTER(wintypes.LPVOID)

class region(ctypes.Structure):
    _fields_ = [("address_array", LpvoidPtr),
                ("regionSize", ctypes.c_size_t)]

# Load the DLL
# advapi32 is needed for some Windows privilege functions

#engine = ctypes.WinDLL("./engine.dll")
engine = ctypes.CDLL("./engine.dll")

# Setup GetProcessIdByName
engine.GetProcessIdByName.argtypes = [ctypes.c_char_p]
engine.GetProcessIdByName.restype = wintypes.DWORD

# Setup EnableDebugPrivilege
engine.EnableDebugPrivilege.restype = wintypes.BOOL

# Setup scan_for_process
engine.scan_for_process.argtypes = [ctypes.c_int, wintypes.DWORD]
engine.scan_for_process.restype = region

engine.scan_again_process.argtypes = [ctypes.c_int, wintypes.DWORD, region]
engine.scan_again_process.restype = region

engine.FreeScannerMemory.argtypes = [region]
engine.FreeScannerMemory.restype = None

engine.write_value.argtypes = [wintypes.LPVOID, ctypes.c_int, wintypes.DWORD]
engine.write_value.restype = ctypes.c_int

result = 0
pid = 0
target_val = 0
addresses_struct = None

def start_action():
    # 1. Get data from the UI entries
    global pid, addresses_struct, target_val
    proc_name = proc_entry.get()
    try:
        target_val = int(val_entry.get())
    except ValueError:
        print("Please enter a valid number for the target value.")
        return

    # 2. Run the logic in a thread so the UI doesn't freeze
    def run_logic():
        global addresses_struct, pid, target_val
        # Enable privileges first

        engine.EnableDebugPrivilege()

        # Convert Python string to C-style bytes
        name_bytes = proc_name.encode('utf-8')
        pid = engine.GetProcessIdByName(name_bytes)
        
        if pid != 0:
            print(f"Target found: {proc_name} (PID: {pid})")
            # Call the C function with the user's inputs
            addresses_struct = engine.scan_for_process(target_val, pid)
            for i in range(addresses_struct.regionSize):
                tempw = addresses_struct.address_array[i]
                if tempw:
                    print(f"  [+] Found at: {hex(tempw)}")
        else:
            print(f"Could not find process: {proc_name}")

    threading.Thread(target=run_logic, daemon=True).start()

def start_search():
    global pid, addresses_struct, target_val
    try:
        target_val = int(val_entry.get())
    except ValueError:
        print("Please enter a valid number for the target value.")
        return
    def run_search():
        global addresses_struct, pid, target_val
        addresses_struct = engine.scan_again_process(target_val, pid, addresses_struct)
        for i in range(addresses_struct.regionSize):
            tempw = addresses_struct.address_array[i]
            if(tempw):
                print(f"found at: {hex(tempw)}")
            else:
                print("no variable left")
        print("done researching for a value")            

    threading.Thread(target=run_search, daemon=True).start()

def write_address():
    global pid, addresses_struct, target_val
    try:
        value_to_write = int(addr_entry.get())
    except ValueError:
        print("Please enter a valid number for the value to write.")
        return
    if addresses_struct and addresses_struct.regionSize > 0:
        def run_write():
            address_to_write = addresses_struct.address_array[0]  # Just take the first address for demo
            result = engine.write_value(address_to_write, value_to_write, pid)
            if result == 0:
                print(f"Successfully wrote {value_to_write} to {hex(address_to_write)}")
            else:
                print(f"Failed to write value. Error code: {result}")

        threading.Thread(target=run_write, daemon=True).start()
    else:
        print("No addresses available to write to.")


@atexit.register
def clear_memory():
    if addresses_struct:
        engine.FreeScannerMemory(addresses_struct)

# --- UI Setup ---
root = tk.Tk()
root.title("Process Scanner")
root.geometry("800x300")

tk.Label(root, text="Process Name:").pack()
proc_entry = tk.Entry(root)
proc_entry.insert(0, "Notepad.exe")
proc_entry.config(width=40)
# set height to 2 lines
proc_entry.pack(ipady=5)

tk.Label(root, text="Target Value (Integer):").pack()
val_entry = tk.Entry(root)
val_entry.config(width=40)
val_entry.insert(0, "1234")
val_entry.pack(ipady=5)

tk.Label(root, text="write value::").pack()
addr_entry = tk.Entry(root)
addr_entry.config(width=40)
addr_entry.insert(0, "0")
addr_entry.pack(ipady=5)


tk.Button(root, text="Search in Memory", command=start_action).pack(pady=10)
tk.Button(root, text="Search Determined Addresses", command=start_search).pack(pady=10)
tk.Button(root, text="override address", command=write_address).pack(pady=10)

root.mainloop()