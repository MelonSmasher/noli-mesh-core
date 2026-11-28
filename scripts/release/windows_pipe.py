"""Windows control-pipe client for the helper smoke; Python standard library only.

It follows the desktop IPC contract Noli and the helper share on Windows: the
endpoint path holds a private key file naming \\\\.\\pipe\\noli-<sha256(path)>-<key>;
every open passes SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, so a server can
identify but never impersonate the client; and the client requires the pipe
object's owner, read through the handle, to be the current user's SID before it
sends anything. The smoke also requires the pipe's DACL to grant only that SID.
"""

import ctypes
from ctypes import wintypes
import hashlib
import re

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_ALL = 0x7
OPEN_EXISTING = 3
SECURITY_SQOS_PRESENT = 0x00100000
SECURITY_IDENTIFICATION = 1 << 16
SE_KERNEL_OBJECT = 6
OWNER_SECURITY_INFORMATION = 0x1
DACL_SECURITY_INFORMATION = 0x4
TOKEN_QUERY = 0x8
TOKEN_USER = 1
INHERIT_ONLY_ACE = 0x8
ACCESS_ALLOWED_ACE_TYPE = 0
OPAQUE_ALLOW_ACE_TYPES = (5, 9, 11)
ERROR_FILE_NOT_FOUND = 2
ERROR_PATH_NOT_FOUND = 3
ERROR_PIPE_BUSY = 231
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
KEY = re.compile(r"[0-9a-f]{32}")

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                 wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
kernel32.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
kernel32.WriteFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.LocalFree.argtypes = [ctypes.c_void_p]
kernel32.GetCurrentProcess.restype = wintypes.HANDLE
advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
advapi32.GetSecurityInfo.restype = wintypes.DWORD
advapi32.GetSecurityInfo.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
                                     ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
                                     ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p)]
advapi32.GetAce.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]


class NotReady(Exception):
    """No listener yet: no key file, an empty one, or no pipe of that name."""


class ACL(ctypes.Structure):
    _fields_ = [("AclRevision", wintypes.BYTE), ("Sbz1", wintypes.BYTE), ("AclSize", wintypes.WORD),
                ("AceCount", wintypes.WORD), ("Sbz2", wintypes.WORD)]


class ACEHeader(ctypes.Structure):
    _fields_ = [("AceType", wintypes.BYTE), ("AceFlags", wintypes.BYTE), ("AceSize", wintypes.WORD)]


def _error():
    return ctypes.WinError(ctypes.get_last_error())


def pipe_name(endpoint, key):
    return "\\\\.\\pipe\\noli-" + hashlib.sha256(endpoint.encode("utf-8")).hexdigest() + "-" + key


def _open(path, access):
    """CreateFileW with identification-only quality of service."""
    handle = kernel32.CreateFileW(path, access, FILE_SHARE_ALL, None, OPEN_EXISTING,
                                  SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, None)
    if handle == INVALID_HANDLE_VALUE:
        code = ctypes.get_last_error()
        if code in (ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_PIPE_BUSY):
            raise NotReady(path)
        raise ctypes.WinError(code)
    return handle


def _sid_string(sid):
    text = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
        raise _error()
    try:
        return text.value
    finally:
        kernel32.LocalFree(text)


def current_user_sid():
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
        raise _error()
    try:
        size = wintypes.DWORD()
        advapi32.GetTokenInformation(token, TOKEN_USER, None, 0, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(token, TOKEN_USER, buffer, size, ctypes.byref(size)):
            raise _error()
        # TOKEN_USER starts with SID_AND_ATTRIBUTES, whose first field is the SID pointer.
        return _sid_string(ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0])
    finally:
        kernel32.CloseHandle(token)


def pipe_security(handle):
    """(owner SID, SIDs the DACL allows in; None for a NULL DACL) of an open pipe."""
    owner, dacl, descriptor = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    status = advapi32.GetSecurityInfo(handle, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                      ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(descriptor))
    if status:
        raise ctypes.WinError(status)
    try:
        if not dacl.value:
            return _sid_string(owner), None
        allowed = []
        for index in range(ACL.from_address(dacl.value).AceCount):
            ace = ctypes.c_void_p()
            if not advapi32.GetAce(dacl, index, ctypes.byref(ace)):
                raise _error()
            header = ACEHeader.from_address(ace.value)
            if header.AceFlags & INHERIT_ONLY_ACE:
                continue
            if header.AceType == ACCESS_ALLOWED_ACE_TYPE:
                # ACCESS_ALLOWED_ACE: header (4 bytes), mask (4 bytes), then the SID.
                allowed.append(_sid_string(ace.value + 8))
            elif header.AceType in OPAQUE_ALLOW_ACE_TYPES:
                allowed.append("opaque")
        return _sid_string(owner), allowed
    finally:
        kernel32.LocalFree(descriptor)


def _read_key(endpoint):
    handle = _open(endpoint, GENERIC_READ)
    try:
        buffer = ctypes.create_string_buffer(64)
        read = wintypes.DWORD()
        if not kernel32.ReadFile(handle, buffer, 64, ctypes.byref(read), None):
            raise _error()
        key = buffer.raw[:read.value].decode("ascii", "replace").strip()
    finally:
        kernel32.CloseHandle(handle)
    if not key:
        raise NotReady(endpoint)
    if not KEY.fullmatch(key):
        raise ValueError("malformed pipe key")
    return key


def foreign_owner_refused(name):
    """The negative control: a pipe owned by another SID (LSA's, on every
    Windows machine) fails the owner check the client applies."""
    handle = _open(name, GENERIC_READ)
    try:
        owner, _ = pipe_security(handle)
    finally:
        kernel32.CloseHandle(handle)
    return owner != current_user_sid()


def request(endpoint, line):
    """Sends one control line to the helper at endpoint and returns its reply
    line, with the pipe's owner and grants as evidence."""
    user = current_user_sid()
    handle = _open(pipe_name(endpoint, _read_key(endpoint)), GENERIC_READ | GENERIC_WRITE)
    try:
        owner, allowed = pipe_security(handle)
        if owner != user:
            raise PermissionError("control pipe is served by another user")
        if allowed != [user]:
            raise PermissionError("control pipe lets another account in")
        written = wintypes.DWORD()
        if not kernel32.WriteFile(handle, line, len(line), ctypes.byref(written), None) or written.value != len(line):
            raise _error()
        reply = b""
        buffer = ctypes.create_string_buffer(65536)
        while not reply.endswith(b"\n"):
            read = wintypes.DWORD()
            if not kernel32.ReadFile(handle, buffer, len(buffer), ctypes.byref(read), None) or read.value == 0:
                raise _error()
            reply += buffer.raw[:read.value]
            if len(reply) > 1024 * 1024:
                raise ValueError("control reply too large")
        return reply, owner, allowed
    finally:
        kernel32.CloseHandle(handle)


# Starting the helper with a standard user's token. The runner is a Windows
# service, and SCM gives service processes High integrity and privileges such
# as SeImpersonatePrivilege, so TokenElevation reports elevated even for the
# non-admin gitlab-runner account and the helper (correctly) refuses to run.
# Noli starts the helper from an interactive user's filtered token, so the
# smoke reproduces that token: a UAC-style restricted copy of its own (LUA_TOKEN,
# every privilege but SeChangeNotifyPrivilege removed, Administrators deny-only)
# at Medium integrity.

TOKEN_ASSIGN_PRIMARY = 0x1
TOKEN_DUPLICATE = 0x2
TOKEN_ADJUST_DEFAULT = 0x80
TOKEN_ELEVATION = 20
TOKEN_INTEGRITY_LEVEL = 25
DISABLE_MAX_PRIVILEGE = 0x1
LUA_TOKEN = 0x4
SE_GROUP_INTEGRITY = 0x20
HANDLE_FLAG_INHERIT = 0x1
STARTF_USESTDHANDLES = 0x100
CREATE_NO_WINDOW = 0x08000000
CREATE_UNICODE_ENVIRONMENT = 0x400
WAIT_OBJECT_0 = 0
STILL_ACTIVE = 259


class SIDAndAttributes(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class SecurityAttributes(ctypes.Structure):
    _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p), ("bInheritHandle", wintypes.BOOL)]


class StartupInfo(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR), ("lpDesktop", wintypes.LPWSTR),
                ("lpTitle", wintypes.LPWSTR), ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
                ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD), ("dwXCountChars", wintypes.DWORD),
                ("dwYCountChars", wintypes.DWORD), ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD), ("lpReserved2", ctypes.c_void_p),
                ("hStdInput", wintypes.HANDLE), ("hStdOutput", wintypes.HANDLE), ("hStdError", wintypes.HANDLE)]


class ProcessInformation(ctypes.Structure):
    _fields_ = [("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
                ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD)]


advapi32.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
advapi32.CreateRestrictedToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                           wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
                                           ctypes.POINTER(wintypes.HANDLE)]
advapi32.SetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
advapi32.GetLengthSid.argtypes = [ctypes.c_void_p]
advapi32.GetLengthSid.restype = wintypes.DWORD
advapi32.CreateProcessAsUserW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p,
                                          ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p,
                                          wintypes.LPCWSTR, ctypes.POINTER(StartupInfo),
                                          ctypes.POINTER(ProcessInformation)]
kernel32.CreatePipe.argtypes = [ctypes.POINTER(wintypes.HANDLE), ctypes.POINTER(wintypes.HANDLE),
                                ctypes.POINTER(SecurityAttributes), wintypes.DWORD]
kernel32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.WaitForSingleObject.restype = wintypes.DWORD
kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]


def _token_dword(token, kind):
    value, size = wintypes.DWORD(), wintypes.DWORD()
    if not advapi32.GetTokenInformation(token, kind, ctypes.byref(value), ctypes.sizeof(value), ctypes.byref(size)):
        raise _error()
    return value.value


def elevated():
    """TokenElevation of this process, as the helper reads its own."""
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
        raise _error()
    try:
        return _token_dword(token, TOKEN_ELEVATION) != 0
    finally:
        kernel32.CloseHandle(token)


def _sid(text):
    sid = ctypes.c_void_p()
    if not advapi32.ConvertStringSidToSidW(text, ctypes.byref(sid)):
        raise _error()
    return sid


def standard_user_token():
    """A primary token like UAC's filtered token for this process's user."""
    token = wintypes.HANDLE()
    access = TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), access, ctypes.byref(token)):
        raise _error()
    administrators, medium = _sid("S-1-5-32-544"), _sid("S-1-16-8192")
    try:
        deny = SIDAndAttributes(administrators.value, 0)
        restricted = wintypes.HANDLE()
        if not advapi32.CreateRestrictedToken(token, DISABLE_MAX_PRIVILEGE | LUA_TOKEN, 1, ctypes.byref(deny),
                                              0, None, 0, None, ctypes.byref(restricted)):
            raise _error()
        label = SIDAndAttributes(medium.value, SE_GROUP_INTEGRITY)
        if not advapi32.SetTokenInformation(restricted, TOKEN_INTEGRITY_LEVEL, ctypes.byref(label),
                                            ctypes.sizeof(label) + advapi32.GetLengthSid(medium)):
            kernel32.CloseHandle(restricted)
            raise _error()
        if _token_dword(restricted, TOKEN_ELEVATION):
            kernel32.CloseHandle(restricted)
            raise PermissionError("the restricted token is still elevated")
        return restricted
    finally:
        kernel32.CloseHandle(token)
        kernel32.LocalFree(administrators)
        kernel32.LocalFree(medium)

class StandardUserProcess:
    """The subset of subprocess.Popen the smoke uses, for a process started
    with standard_user_token(): stdin and stderr pipes, stdout to NUL."""

    def __init__(self, argv):
        import msvcrt
        import subprocess
        token = standard_user_token()
        inherit = SecurityAttributes(ctypes.sizeof(SecurityAttributes), None, True)
        stdin_read, stdin_write = wintypes.HANDLE(), wintypes.HANDLE()
        stderr_read, stderr_write = wintypes.HANDLE(), wintypes.HANDLE()
        child = []
        try:
            for read, write, keep, give in ((stdin_read, stdin_write, stdin_write, stdin_read),
                                            (stderr_read, stderr_write, stderr_read, stderr_write)):
                if not kernel32.CreatePipe(ctypes.byref(read), ctypes.byref(write), ctypes.byref(inherit), 0):
                    raise _error()
                child.append(give)
                kernel32.SetHandleInformation(keep, HANDLE_FLAG_INHERIT, 0)
            null = kernel32.CreateFileW("NUL", GENERIC_WRITE, FILE_SHARE_ALL, ctypes.byref(inherit), OPEN_EXISTING, 0, None)
            if null == INVALID_HANDLE_VALUE:
                raise _error()
            child.append(wintypes.HANDLE(null))
            startup = StartupInfo(cb=ctypes.sizeof(StartupInfo), dwFlags=STARTF_USESTDHANDLES,
                                  hStdInput=stdin_read, hStdOutput=null, hStdError=stderr_write)
            info = ProcessInformation()
            command = ctypes.create_unicode_buffer(subprocess.list2cmdline(argv))
            if not advapi32.CreateProcessAsUserW(token, None, command, None, None, True,
                                                 CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, None, None,
                                                 ctypes.byref(startup), ctypes.byref(info)):
                raise _error()
        except BaseException:
            for handle in (stdin_write, stderr_read):
                if handle.value:
                    kernel32.CloseHandle(handle)
            raise
        finally:
            for handle in child:
                kernel32.CloseHandle(handle)
            kernel32.CloseHandle(token)
        kernel32.CloseHandle(info.hThread)
        self._process = info.hProcess
        self.pid = info.dwProcessId
        self.returncode = None
        self.stdin = open(msvcrt.open_osfhandle(stdin_write.value, 0), "wb", buffering=0)
        self.stderr = open(msvcrt.open_osfhandle(stderr_read.value, 0), "rb", buffering=0)

    def poll(self):
        if self.returncode is None and kernel32.WaitForSingleObject(self._process, 0) == WAIT_OBJECT_0:
            code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(self._process, ctypes.byref(code)):
                raise _error()
            self.returncode = code.value
        return self.returncode

    def wait(self, timeout=None):
        import subprocess
        import time
        deadline = None if timeout is None else time.monotonic() + timeout
        while self.poll() is None:
            if deadline is not None and time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired("noli-mesh", timeout)
            time.sleep(0.05)
        return self.returncode

    def kill(self):
        if self.poll() is None:
            kernel32.TerminateProcess(self._process, 1)
