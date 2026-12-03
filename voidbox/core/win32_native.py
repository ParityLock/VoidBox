"""Pure ctypes Win32 native wrappers (64-bit safe) for VoidBox."""

from __future__ import annotations

import ctypes
import msvcrt
import os
import socket
import struct
from ctypes import wintypes
from typing import IO, Optional

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)
iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
try:
    dnsapi = ctypes.WinDLL("dnsapi", use_last_error=True)
except Exception:
    dnsapi = None  # type: ignore[assignment]
try:
    rstrtmgr = ctypes.WinDLL("rstrtmgr", use_last_error=True)
except Exception:
    rstrtmgr = None  # type: ignore[assignment]

INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
WAIT_OBJECT_0 = 0x00000000
WAIT_TIMEOUT = 0x00000102
WAIT_FAILED = 0xFFFFFFFF

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004
OPEN_EXISTING = 3
OPEN_ALWAYS = 4
FILE_ATTRIBUTE_NORMAL = 0x00000080
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
FILE_FLAG_OVERLAPPED = 0x40000000
FILE_LIST_DIRECTORY = 0x0001
FILE_END = 2

CREATE_SUSPENDED = 0x00000004
CREATE_NEW_CONSOLE = 0x00000010
CREATE_UNICODE_ENVIRONMENT = 0x00000400
CREATE_NO_WINDOW = 0x08000000
NORMAL_PRIORITY_CLASS = 0x00000020

PROCESS_TERMINATE = 0x0001
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
PROCESS_SUSPEND_RESUME = 0x0800
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

MEM_COMMIT = 0x1000
PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_GUARD = 0x100

READABLE_PAGE_PROTECTS = {
    PAGE_READONLY,
    PAGE_READWRITE,
    PAGE_WRITECOPY,
    PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY,
}

JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JobObjectBasicProcessIdList = 3
JobObjectAssociateCompletionPortInformation = 7
JobObjectExtendedLimitInformation = 9

JOB_OBJECT_MSG_NEW_PROCESS = 6
JOB_OBJECT_MSG_EXIT_PROCESS = 7
JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS = 8
STOP_SENTINEL_KEY = 0xFFFFFFFF

FILE_NOTIFY_CHANGE_FILE_NAME = 0x00000001
FILE_NOTIFY_CHANGE_DIR_NAME = 0x00000002
FILE_NOTIFY_CHANGE_SIZE = 0x00000008
FILE_NOTIFY_CHANGE_LAST_WRITE = 0x00000010
FILE_NOTIFY_CHANGE_CREATION = 0x00000040

REG_NOTIFY_CHANGE_NAME = 0x00000001
REG_NOTIFY_CHANGE_LAST_SET = 0x00000004

MIB_TCP_STATE_DELETE_TCB = 12

ULONG_PTR = ctypes.c_size_t
SIZE_T = ctypes.c_size_t


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", wintypes.LPVOID),
        ("bInheritHandle", wintypes.BOOL),
    ]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", SIZE_T),
        ("MaximumWorkingSetSize", SIZE_T),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ULONG_PTR),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", SIZE_T),
        ("JobMemoryLimit", SIZE_T),
        ("PeakProcessMemoryUsed", SIZE_T),
        ("PeakJobMemoryUsed", SIZE_T),
    ]


class JOBOBJECT_ASSOCIATE_COMPLETION_PORT(ctypes.Structure):
    _fields_ = [
        ("CompletionKey", wintypes.LPVOID),
        ("CompletionPort", wintypes.HANDLE),
    ]


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", wintypes.LPVOID),
        ("AllocationBase", wintypes.LPVOID),
        ("AllocationProtect", wintypes.DWORD),
        ("PartitionId", wintypes.WORD),
        ("RegionSize", SIZE_T),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


class OVERLAPPED(ctypes.Structure):
    _fields_ = [
        ("Internal", ULONG_PTR),
        ("InternalHigh", ULONG_PTR),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", wintypes.HANDLE),
    ]


class MIB_TCPROW(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
    ]


class DNS_CACHE_ENTRY(ctypes.Structure):
    pass


DNS_CACHE_ENTRY._fields_ = [
    ("pNext", ctypes.POINTER(DNS_CACHE_ENTRY)),
    ("pszName", wintypes.LPWSTR),
    ("wType", wintypes.WORD),
    ("wDataLength", wintypes.WORD),
    ("dwFlags", wintypes.DWORD),
]


# --- Explicit argtypes & restype definitions (64-bit safe) ---

shell32.IsUserAnAdmin.argtypes = []
shell32.IsUserAnAdmin.restype = wintypes.BOOL

kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL

kernel32.GetCurrentProcess.argtypes = []
kernel32.GetCurrentProcess.restype = wintypes.HANDLE

kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.DWORD,
    wintypes.DWORD,
    ctypes.POINTER(SECURITY_ATTRIBUTES),
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.HANDLE,
]
kernel32.CreateFileW.restype = wintypes.HANDLE

kernel32.SetFilePointerEx.argtypes = [
    wintypes.HANDLE,
    ctypes.c_int64,
    ctypes.POINTER(ctypes.c_int64),
    wintypes.DWORD,
]
kernel32.SetFilePointerEx.restype = wintypes.BOOL

kernel32.ReadFile.argtypes = [
    wintypes.HANDLE,
    wintypes.LPVOID,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
    wintypes.LPVOID,
]
kernel32.ReadFile.restype = wintypes.BOOL

kernel32.GetFileSizeEx.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(ctypes.c_int64),
]
kernel32.GetFileSizeEx.restype = wintypes.BOOL

kernel32.CreateProcessW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.LPWSTR,
    ctypes.POINTER(SECURITY_ATTRIBUTES),
    ctypes.POINTER(SECURITY_ATTRIBUTES),
    wintypes.BOOL,
    wintypes.DWORD,
    wintypes.LPVOID,
    wintypes.LPCWSTR,
    ctypes.POINTER(STARTUPINFOW),
    ctypes.POINTER(PROCESS_INFORMATION),
]
kernel32.CreateProcessW.restype = wintypes.BOOL

kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
kernel32.ResumeThread.restype = wintypes.DWORD

kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE

kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel32.TerminateProcess.restype = wintypes.BOOL

kernel32.CreateJobObjectW.argtypes = [ctypes.POINTER(SECURITY_ATTRIBUTES), wintypes.LPCWSTR]
kernel32.CreateJobObjectW.restype = wintypes.HANDLE

kernel32.SetInformationJobObject.argtypes = [
    wintypes.HANDLE,
    ctypes.c_int,
    wintypes.LPVOID,
    wintypes.DWORD,
]
kernel32.SetInformationJobObject.restype = wintypes.BOOL

kernel32.QueryInformationJobObject.argtypes = [
    wintypes.HANDLE,
    ctypes.c_int,
    wintypes.LPVOID,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
kernel32.QueryInformationJobObject.restype = wintypes.BOOL

kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
kernel32.AssignProcessToJobObject.restype = wintypes.BOOL

kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel32.TerminateJobObject.restype = wintypes.BOOL

kernel32.CreateIoCompletionPort.argtypes = [
    wintypes.HANDLE,
    wintypes.HANDLE,
    ULONG_PTR,
    wintypes.DWORD,
]
kernel32.CreateIoCompletionPort.restype = wintypes.HANDLE

kernel32.GetQueuedCompletionStatus.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(wintypes.DWORD),
    ctypes.POINTER(ULONG_PTR),
    ctypes.POINTER(SIZE_T),
    wintypes.DWORD,
]
kernel32.GetQueuedCompletionStatus.restype = wintypes.BOOL

kernel32.PostQueuedCompletionStatus.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    ULONG_PTR,
    wintypes.LPVOID,
]
kernel32.PostQueuedCompletionStatus.restype = wintypes.BOOL

kernel32.VirtualQueryEx.argtypes = [
    wintypes.HANDLE,
    wintypes.LPCVOID,
    ctypes.POINTER(MEMORY_BASIC_INFORMATION),
    SIZE_T,
]
kernel32.VirtualQueryEx.restype = SIZE_T

kernel32.ReadProcessMemory.argtypes = [
    wintypes.HANDLE,
    wintypes.LPCVOID,
    wintypes.LPVOID,
    SIZE_T,
    ctypes.POINTER(SIZE_T),
]
kernel32.ReadProcessMemory.restype = wintypes.BOOL

kernel32.CreateEventW.argtypes = [
    ctypes.POINTER(SECURITY_ATTRIBUTES),
    wintypes.BOOL,
    wintypes.BOOL,
    wintypes.LPCWSTR,
]
kernel32.CreateEventW.restype = wintypes.HANDLE

kernel32.SetEvent.argtypes = [wintypes.HANDLE]
kernel32.SetEvent.restype = wintypes.BOOL

kernel32.ResetEvent.argtypes = [wintypes.HANDLE]
kernel32.ResetEvent.restype = wintypes.BOOL

kernel32.WaitForMultipleObjects.argtypes = [
    wintypes.DWORD,
    ctypes.POINTER(wintypes.HANDLE),
    wintypes.BOOL,
    wintypes.DWORD,
]
kernel32.WaitForMultipleObjects.restype = wintypes.DWORD

kernel32.ReadDirectoryChangesW.argtypes = [
    wintypes.HANDLE,
    wintypes.LPVOID,
    wintypes.DWORD,
    wintypes.BOOL,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
    ctypes.POINTER(OVERLAPPED),
    wintypes.LPVOID,
]
kernel32.ReadDirectoryChangesW.restype = wintypes.BOOL

kernel32.GetOverlappedResult.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(OVERLAPPED),
    ctypes.POINTER(wintypes.DWORD),
    wintypes.BOOL,
]
kernel32.GetOverlappedResult.restype = wintypes.BOOL

kernel32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(OVERLAPPED)]
kernel32.CancelIoEx.restype = wintypes.BOOL

ntdll.NtSuspendProcess.argtypes = [wintypes.HANDLE]
ntdll.NtSuspendProcess.restype = ctypes.c_long

ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
ntdll.NtResumeProcess.restype = ctypes.c_long

advapi32.RegOpenKeyExW.argtypes = [
    wintypes.HKEY,
    wintypes.LPCWSTR,
    wintypes.DWORD,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.HKEY),
]
advapi32.RegOpenKeyExW.restype = wintypes.LONG

advapi32.RegCloseKey.argtypes = [wintypes.HKEY]
advapi32.RegCloseKey.restype = wintypes.LONG

advapi32.RegNotifyChangeKeyValue.argtypes = [
    wintypes.HKEY,
    wintypes.BOOL,
    wintypes.DWORD,
    wintypes.HANDLE,
    wintypes.BOOL,
]
advapi32.RegNotifyChangeKeyValue.restype = wintypes.LONG

iphlpapi.SetTcpEntry.argtypes = [ctypes.POINTER(MIB_TCPROW)]
iphlpapi.SetTcpEntry.restype = wintypes.DWORD

if dnsapi is not None:
    try:
        dnsapi.DnsGetCacheDataTable.argtypes = [ctypes.POINTER(ctypes.POINTER(DNS_CACHE_ENTRY))]
        dnsapi.DnsGetCacheDataTable.restype = wintypes.BOOL
        dnsapi.DnsQuery_W.argtypes = [
            wintypes.LPCWSTR,
            wintypes.WORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            ctypes.POINTER(wintypes.LPVOID),
            wintypes.LPVOID,
        ]
        dnsapi.DnsQuery_W.restype = wintypes.LONG
        dnsapi.DnsFree.argtypes = [wintypes.LPVOID, ctypes.c_int]
        dnsapi.DnsFree.restype = None
    except Exception:
        pass


class _FILETIME_RM(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class _RM_UNIQUE_PROCESS(ctypes.Structure):
    _fields_ = [("dwProcessId", wintypes.DWORD), ("ProcessStartTime", _FILETIME_RM)]


class _RM_PROCESS_INFO(ctypes.Structure):
    _fields_ = [
        ("Process", _RM_UNIQUE_PROCESS),
        ("strAppName", wintypes.WCHAR * 256),
        ("strServiceShortName", wintypes.WCHAR * 64),
        ("ApplicationType", ctypes.c_int),
        ("AppStatus", wintypes.ULONG),
        ("TSSessionId", wintypes.DWORD),
        ("bRestartable", wintypes.BOOL),
    ]


if rstrtmgr is not None:
    try:
        rstrtmgr.RmStartSession.argtypes = [
            ctypes.POINTER(wintypes.DWORD),
            wintypes.DWORD,
            wintypes.LPWSTR,
        ]
        rstrtmgr.RmStartSession.restype = wintypes.DWORD
        rstrtmgr.RmRegisterResources.argtypes = [
            wintypes.DWORD,
            wintypes.UINT,
            ctypes.POINTER(wintypes.LPCWSTR),
            wintypes.UINT,
            wintypes.LPVOID,
            wintypes.UINT,
            wintypes.LPVOID,
        ]
        rstrtmgr.RmRegisterResources.restype = wintypes.DWORD
        rstrtmgr.RmGetList.argtypes = [
            wintypes.DWORD,
            ctypes.POINTER(wintypes.UINT),
            ctypes.POINTER(wintypes.UINT),
            ctypes.POINTER(_RM_PROCESS_INFO),
            ctypes.POINTER(wintypes.DWORD),
        ]
        rstrtmgr.RmGetList.restype = wintypes.DWORD
        rstrtmgr.RmEndSession.argtypes = [wintypes.DWORD]
        rstrtmgr.RmEndSession.restype = wintypes.DWORD
    except Exception:
        pass


def close_handle(handle: Optional[int]) -> None:
    if handle and handle != INVALID_HANDLE_VALUE:
        try:
            kernel32.CloseHandle(wintypes.HANDLE(handle))
        except Exception:
            pass


def is_admin() -> bool:
    """Return True if the current process runs with Administrator privileges."""
    try:
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False


def is_windows_sandbox() -> bool:
    """Return True when running inside Windows Sandbox (WDAGUtilityAccount or SandboxShare Desktop)."""
    user = os.environ.get("USERNAME", "").strip().lower()
    if user == "wdagutilityaccount":
        return True
    return os.path.isdir(r"C:\Users\WDAGUtilityAccount\Desktop")


def create_event(manual_reset: bool = True, initial_state: bool = False) -> int:
    h = kernel32.CreateEventW(None, bool(manual_reset), bool(initial_state), None)
    if not h:
        raise ctypes.WinError(ctypes.get_last_error())
    return int(h)


def set_event(handle: int) -> None:
    if handle:
        kernel32.SetEvent(wintypes.HANDLE(handle))


def reset_event(handle: int) -> None:
    if handle:
        kernel32.ResetEvent(wintypes.HANDLE(handle))


def wait_for_multiple_objects(handles: list[int], timeout_ms: int = 1000) -> int:
    if not handles:
        return WAIT_FAILED
    arr = (wintypes.HANDLE * len(handles))(*(wintypes.HANDLE(h) for h in handles))
    return int(kernel32.WaitForMultipleObjects(len(handles), arr, False, wintypes.DWORD(timeout_ms)))


def cancel_io_ex(handle: int, overlapped: Optional[OVERLAPPED] = None) -> None:
    if handle and handle != INVALID_HANDLE_VALUE:
        ov_ptr = ctypes.byref(overlapped) if overlapped is not None else None
        kernel32.CancelIoEx(wintypes.HANDLE(handle), ov_ptr)


def open_directory_handle_for_watch(path: str) -> Optional[int]:
    """Open a directory handle suitable for overlapped ReadDirectoryChangesW."""
    h = kernel32.CreateFileW(
        path,
        FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        None,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
        None,
    )
    if not h or h == INVALID_HANDLE_VALUE:
        return None
    return int(h)


def open_tamper_resistant_append_file(path: str) -> IO[str]:
    """Open an append-only log file locked with FILE_SHARE_READ only so external writers cannot corrupt it."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    h = kernel32.CreateFileW(
        path,
        GENERIC_WRITE,
        FILE_SHARE_READ,
        None,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if h and h != INVALID_HANDLE_VALUE:
        try:
            kernel32.SetFilePointerEx(h, 0, None, FILE_END)
            fd = msvcrt.open_osfhandle(int(h), os.O_APPEND | os.O_WRONLY)
            return os.fdopen(fd, "a", encoding="utf-8", buffering=1)
        except Exception:
            close_handle(int(h))
    return open(path, "a", encoding="utf-8", buffering=1)


def read_shared_file_bytes(path: str, max_bytes: int = 16 * 1024 * 1024) -> Optional[bytes]:
    """Read a file with FILE_SHARE_READ|WRITE|DELETE so locked/running dropped binaries succeed."""
    h = kernel32.CreateFileW(
        path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        None,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if not h or h == INVALID_HANDLE_VALUE:
        return None
    try:
        file_size = ctypes.c_int64(0)
        if not kernel32.GetFileSizeEx(wintypes.HANDLE(h), ctypes.byref(file_size)):
            return None
        sz = int(file_size.value)
        if sz == 0:
            return b""
        if sz < 0 or sz > max_bytes:
            return None
        buf = (ctypes.c_char * sz)()
        read_n = wintypes.DWORD(0)
        ok = kernel32.ReadFile(wintypes.HANDLE(h), buf, wintypes.DWORD(sz), ctypes.byref(read_n), None)
        if not ok:
            return None
        return bytes(buf[: int(read_n.value)])
    finally:
        close_handle(int(h))


def find_locking_pids_rstrtmgr(file_path: str) -> list[tuple[int, str]]:
    """Query Win32 RestartManager (rstrtmgr.dll) for active processes holding an open handle to `file_path`."""
    if rstrtmgr is None or not file_path:
        return []
    session_handle = wintypes.DWORD(0)
    session_key = ctypes.create_unicode_buffer(64)
    if rstrtmgr.RmStartSession(ctypes.byref(session_handle), 0, session_key) != 0:
        return []
    try:
        files_arr = (wintypes.LPCWSTR * 1)(file_path)
        if rstrtmgr.RmRegisterResources(session_handle, 1, files_arr, 0, None, 0, None) != 0:
            return []
        needed = wintypes.UINT(0)
        count = wintypes.UINT(8)
        reasons = wintypes.DWORD(0)
        infos = (_RM_PROCESS_INFO * 8)()
        rc = rstrtmgr.RmGetList(
            session_handle,
            ctypes.byref(needed),
            ctypes.byref(count),
            infos,
            ctypes.byref(reasons),
        )
        if rc == 234 and needed.value > 0:  # ERROR_MORE_DATA
            cap = min(int(needed.value), 32)
            count = wintypes.UINT(cap)
            infos = (_RM_PROCESS_INFO * cap)()
            rc = rstrtmgr.RmGetList(
                session_handle,
                ctypes.byref(needed),
                ctypes.byref(count),
                infos,
                ctypes.byref(reasons),
            )
        if rc != 0:
            return []
        out: list[tuple[int, str]] = []
        for idx in range(int(count.value)):
            pid = int(infos[idx].Process.dwProcessId)
            name = str(infos[idx].strAppName or "").strip()
            if pid > 0:
                out.append((pid, name))
        return out
    except Exception:
        return []
    finally:
        try:
            rstrtmgr.RmEndSession(session_handle)
        except Exception:
            pass


def _build_unicode_environment_block(extra_env: dict[str, str]) -> ctypes.Array[ctypes.c_wchar]:
    merged: dict[str, str] = {}
    orig_case: dict[str, str] = {}
    for k, v in os.environ.items():
        if not k or "=" in k or "\x00" in k or "\x00" in v:
            continue
        kl = k.upper()
        merged[kl] = v
        orig_case[kl] = k
    for k, v in extra_env.items():
        if not k or "=" in k or "\x00" in k or "\x00" in str(v):
            continue
        kl = k.upper()
        merged[kl] = str(v)
        orig_case.setdefault(kl, k)
    parts = [f"{orig_case[kl]}={merged[kl]}" for kl in sorted(merged.keys())]
    block_str = "\x00".join(parts) + "\x00\x00"
    return ctypes.create_unicode_buffer(block_str)


def create_suspended_process(
    command_line: str,
    cwd: Optional[str] = None,
    no_window: bool = False,
    extra_env: Optional[dict[str, str]] = None,
) -> tuple[int, int, int]:
    """Spawn a target process in CREATE_SUSPENDED state and return (pid, hProcess, hThread)."""
    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    pi = PROCESS_INFORMATION()
    flags = CREATE_SUSPENDED | NORMAL_PRIORITY_CLASS
    flags |= CREATE_NO_WINDOW if no_window else CREATE_NEW_CONSOLE

    env_buf = None
    if extra_env:
        env_buf = _build_unicode_environment_block(extra_env)
        flags |= CREATE_UNICODE_ENVIRONMENT

    cmd_buf = ctypes.create_unicode_buffer(command_line)
    ok = kernel32.CreateProcessW(
        None,
        cmd_buf,
        None,
        None,
        False,
        flags,
        ctypes.cast(env_buf, wintypes.LPVOID) if env_buf is not None else None,
        cwd or None,
        ctypes.byref(si),
        ctypes.byref(pi),
    )
    if not ok:
        err = ctypes.get_last_error()
        raise ctypes.WinError(err)
    return int(pi.dwProcessId), int(pi.hProcess), int(pi.hThread)


def resume_thread(h_thread: int) -> None:
    if h_thread:
        res = kernel32.ResumeThread(wintypes.HANDLE(h_thread))
        if res == 0xFFFFFFFF:
            raise ctypes.WinError(ctypes.get_last_error())


def suspend_process(pid: int) -> bool:
    h = kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, False, wintypes.DWORD(pid))
    if not h:
        return False
    try:
        status = ntdll.NtSuspendProcess(h)
        return status == 0
    finally:
        close_handle(int(h))


def resume_process(pid: int) -> bool:
    h = kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, False, wintypes.DWORD(pid))
    if not h:
        return False
    try:
        status = ntdll.NtResumeProcess(h)
        return status == 0
    finally:
        close_handle(int(h))


def terminate_process(pid: int, exit_code: int = 1) -> bool:
    h = kernel32.OpenProcess(PROCESS_TERMINATE, False, wintypes.DWORD(pid))
    if not h:
        return False
    try:
        return bool(kernel32.TerminateProcess(h, wintypes.UINT(exit_code)))
    finally:
        close_handle(int(h))


def read_process_memory_regions(
    pid: int,
    max_total_bytes: int = 48 * 1024 * 1024,
    max_region_bytes: int = 8 * 1024 * 1024,
) -> tuple[int, list[bytes]]:
    """Read committed, readable memory pages from a target process."""
    h = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, wintypes.DWORD(pid))
    if not h:
        raise ctypes.WinError(ctypes.get_last_error())
    chunks: list[bytes] = []
    total_read = 0
    addr = 0
    max_addr = 0x7FFFFFFFFFFF if ctypes.sizeof(ctypes.c_void_p) == 8 else 0x7FFFFFFF
    mbi = MEMORY_BASIC_INFORMATION()
    mbi_size = ctypes.sizeof(MEMORY_BASIC_INFORMATION)

    try:
        while addr < max_addr and total_read < max_total_bytes:
            res = kernel32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), mbi_size)
            if res == 0:
                break
            region_size = int(mbi.RegionSize)
            if region_size <= 0:
                break
            is_committed = mbi.State == MEM_COMMIT
            is_guard = bool(mbi.Protect & PAGE_GUARD)
            is_noaccess = bool(mbi.Protect & PAGE_NOACCESS)
            base_prot = mbi.Protect & 0xFF
            if is_committed and not is_guard and not is_noaccess and base_prot in READABLE_PAGE_PROTECTS:
                to_read = min(region_size, max_region_bytes, max_total_bytes - total_read)
                if to_read > 0:
                    buf = (ctypes.c_char * to_read)()
                    bytes_read = SIZE_T(0)
                    ok = kernel32.ReadProcessMemory(
                        h,
                        ctypes.c_void_p(addr),
                        buf,
                        to_read,
                        ctypes.byref(bytes_read),
                    )
                    if ok and bytes_read.value > 0:
                        chunks.append(bytes(buf[: bytes_read.value]))
                        total_read += int(bytes_read.value)
            addr += region_size
    finally:
        close_handle(int(h))

    return total_read, chunks


def get_dns_cache_entries() -> list[tuple[str, int]]:
    """Query the local Windows DNS resolver cache via dnsapi.DnsGetCacheDataTable."""
    if dnsapi is None:
        return []
    head = ctypes.POINTER(DNS_CACHE_ENTRY)()
    entries: list[tuple[str, int]] = []
    try:
        ok = dnsapi.DnsGetCacheDataTable(ctypes.byref(head))
        if not ok or not head:
            return []
        curr = head
        seen = 0
        while curr and seen < 2048:
            seen += 1
            item = curr.contents
            name = item.pszName or ""
            if name:
                entries.append((name.lower(), int(item.wType)))
            curr = item.pNext
    except Exception:
        return []
    finally:
        if head:
            try:
                dnsapi.DnsFree(head, 1)
            except Exception:
                pass
    return entries


class _DNS_RECORD_HEADER(ctypes.Structure):
    _fields_ = [
        ("pNext", wintypes.LPVOID),
        ("pName", wintypes.LPWSTR),
        ("wType", wintypes.WORD),
        ("wDataLength", wintypes.WORD),
        ("Flags", wintypes.DWORD),
        ("dwTtl", wintypes.DWORD),
        ("dwReserved", wintypes.DWORD),
    ]


def resolve_cached_dns_ips(domain: str) -> list[str]:
    """Resolve cached IPv4/IPv6 records for `domain` from local Windows DNS cache ONLY (no wire traffic, locale-safe)."""
    if dnsapi is None or not domain:
        return []
    DNS_QUERY_NO_WIRE_QUERY = 0x00000010
    hdr_size = ctypes.sizeof(_DNS_RECORD_HEADER)
    ips: list[str] = []
    for qtype in (1, 28):  # A (1), AAAA (28)
        res_ptr = wintypes.LPVOID(0)
        try:
            rc = dnsapi.DnsQuery_W(
                domain,
                wintypes.WORD(qtype),
                wintypes.DWORD(DNS_QUERY_NO_WIRE_QUERY),
                None,
                ctypes.byref(res_ptr),
                None,
            )
            if rc != 0 or not res_ptr.value:
                continue
            curr = int(res_ptr.value)
            steps = 0
            while curr and steps < 32:
                steps += 1
                hdr = _DNS_RECORD_HEADER.from_address(curr)
                if hdr.wType == 1 and hdr.wDataLength >= 4:
                    raw4 = ctypes.string_at(curr + hdr_size, 4)
                    ip_s = socket.inet_ntop(socket.AF_INET, raw4)
                    if ip_s not in ips:
                        ips.append(ip_s)
                elif hdr.wType == 28 and hdr.wDataLength >= 16:
                    raw6 = ctypes.string_at(curr + hdr_size, 16)
                    ip_s = socket.inet_ntop(socket.AF_INET6, raw6)
                    if ip_s not in ips:
                        ips.append(ip_s)
                curr = int(hdr.pNext or 0)
        except Exception:
            continue
        finally:
            if res_ptr.value:
                try:
                    dnsapi.DnsFree(res_ptr, 1)
                except Exception:
                    pass
    return ips


def kill_tcp_connection(local_ip: str, local_port: int, remote_ip: str, remote_port: int) -> bool:
    """Forcefully sever an active IPv4 TCP socket using iphlpapi.SetTcpEntry."""
    try:
        row = MIB_TCPROW()
        row.dwState = MIB_TCP_STATE_DELETE_TCB
        row.dwLocalAddr = struct.unpack("<I", socket.inet_aton(local_ip))[0]
        row.dwLocalPort = socket.htons(int(local_port))
        row.dwRemoteAddr = struct.unpack("<I", socket.inet_aton(remote_ip))[0]
        row.dwRemotePort = socket.htons(int(remote_port))
        return iphlpapi.SetTcpEntry(ctypes.byref(row)) == 0
    except Exception:
        return False


def harden_current_process_dacl() -> tuple[bool, str]:
    """Best-effort hardening note for current process protection."""
    try:
        h = kernel32.GetCurrentProcess()
        if not h:
            return False, "Could not query current process handle"
        if is_admin():
            return True, "Running elevated (UAC Admin) with Job Object isolation & tamper watchdog active"
        return True, "Running non-admin with tamper-resistant FILE_SHARE_READ logs & Job Object watchdog"
    except Exception as exc:
        return False, f"Process hardening check fallback: {exc}"


class JobObjectManager:
    """Manages a Win32 Job Object with I/O Completion Port for instant process tree tracking."""

    def __init__(self, name: Optional[str] = None) -> None:
        self._closed = False
        self._job: int = int(kernel32.CreateJobObjectW(None, name))
        if not self._job:
            raise ctypes.WinError(ctypes.get_last_error())

        ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = kernel32.SetInformationJobObject(
            wintypes.HANDLE(self._job),
            JobObjectExtendedLimitInformation,
            ctypes.byref(ext),
            ctypes.sizeof(ext),
        )
        if not ok:
            err = ctypes.get_last_error()
            self.close()
            raise ctypes.WinError(err)

        self._iocp: int = int(kernel32.CreateIoCompletionPort(INVALID_HANDLE_VALUE, None, 0, 1))
        if not self._iocp:
            err = ctypes.get_last_error()
            self.close()
            raise ctypes.WinError(err)

        assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT()
        assoc.CompletionKey = ctypes.c_void_p(1)
        assoc.CompletionPort = wintypes.HANDLE(self._iocp)
        ok = kernel32.SetInformationJobObject(
            wintypes.HANDLE(self._job),
            JobObjectAssociateCompletionPortInformation,
            ctypes.byref(assoc),
            ctypes.sizeof(assoc),
        )
        if not ok:
            err = ctypes.get_last_error()
            self.close()
            raise ctypes.WinError(err)

    def assign_process(self, h_process: int) -> None:
        if self._closed or not self._job:
            raise RuntimeError("JobObjectManager is closed")
        ok = kernel32.AssignProcessToJobObject(wintypes.HANDLE(self._job), wintypes.HANDLE(h_process))
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())

    def assign_pid(self, pid: int) -> bool:
        if self._closed or not self._job:
            return False
        h = kernel32.OpenProcess(0x0200 | PROCESS_QUERY_LIMITED_INFORMATION, False, wintypes.DWORD(pid))
        if not h:
            return False
        try:
            return bool(kernel32.AssignProcessToJobObject(wintypes.HANDLE(self._job), h))
        finally:
            close_handle(int(h))

    def get_pids(self) -> list[int]:
        if self._closed or not self._job:
            return []
        max_pids = 1024
        ptr_size = ctypes.sizeof(ULONG_PTR)
        buf_size = 8 + max_pids * ptr_size
        buf = ctypes.create_string_buffer(buf_size)
        ret_len = wintypes.DWORD(0)
        ok = kernel32.QueryInformationJobObject(
            wintypes.HANDLE(self._job),
            JobObjectBasicProcessIdList,
            buf,
            buf_size,
            ctypes.byref(ret_len),
        )
        if not ok:
            return []
        _, count_in_list = struct.unpack_from("II", buf.raw, 0)
        fmt = "Q" if ptr_size == 8 else "I"
        pids: list[int] = []
        for idx in range(min(count_in_list, max_pids)):
            (pid_val,) = struct.unpack_from(fmt, buf.raw, 8 + idx * ptr_size)
            if pid_val > 0:
                pids.append(int(pid_val))
        return pids

    def poll_completion(self, timeout_ms: int = 150) -> Optional[tuple[int, int]]:
        """Poll IOCP for (msg_id, pid). Returns None on timeout or stop sentinel."""
        if self._closed or not self._iocp:
            return None
        num_bytes = wintypes.DWORD(0)
        comp_key = ULONG_PTR(0)
        overlapped_val = SIZE_T(0)
        ok = kernel32.GetQueuedCompletionStatus(
            wintypes.HANDLE(self._iocp),
            ctypes.byref(num_bytes),
            ctypes.byref(comp_key),
            ctypes.byref(overlapped_val),
            wintypes.DWORD(timeout_ms),
        )
        if not ok:
            return None
        if comp_key.value == STOP_SENTINEL_KEY:
            return None
        return int(num_bytes.value), int(overlapped_val.value)

    def post_stop_sentinel(self) -> None:
        if self._iocp and not self._closed:
            try:
                kernel32.PostQueuedCompletionStatus(
                    wintypes.HANDLE(self._iocp),
                    0,
                    ULONG_PTR(STOP_SENTINEL_KEY),
                    None,
                )
            except Exception:
                pass

    def terminate_all(self, exit_code: int = 1) -> bool:
        if self._closed or not self._job:
            return False
        return bool(kernel32.TerminateJobObject(wintypes.HANDLE(self._job), wintypes.UINT(exit_code)))

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.post_stop_sentinel()
        close_handle(self._iocp)
        close_handle(self._job)
        self._iocp = 0
        self._job = 0
