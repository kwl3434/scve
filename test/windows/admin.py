"""Creates the first administrator: admin.py SCVE DATA, password in SCVE_TEST_PASSWORD.

scve reads the password from a console, so this types into its own console."""
import ctypes, os, subprocess, sys, time
from ctypes import wintypes

k = ctypes.WinDLL("kernel32", use_last_error=True)
k.FreeConsole()
k.AllocConsole()
k.CreateFileW.restype = wintypes.HANDLE
con = k.CreateFileW("CONIN$", 0xC0000000, 3, None, 3, 0, None)


class Key(ctypes.Structure):
    _fields_ = [("down", wintypes.BOOL), ("repeat", wintypes.WORD), ("vk", wintypes.WORD), ("scan", wintypes.WORD), ("char", wintypes.WCHAR), ("state", wintypes.DWORD)]


class Record(ctypes.Structure):
    _fields_ = [("type", wintypes.WORD), ("key", Key)]


def send(text):
    for c in text:
        for down in (True, False):
            r = Record(1, Key(down, 1, 13 if c == "\r" else 0, 0, c, 0))
            n = wintypes.DWORD()
            if not k.WriteConsoleInputW(wintypes.HANDLE(con), ctypes.byref(r), 1, ctypes.byref(n)):
                raise ctypes.WinError(ctypes.get_last_error())


with open("CONIN$") as stdin, open("CONOUT$", "w") as stdout:
    p = subprocess.Popen([sys.argv[1], "serve", "init-admin", "--data", sys.argv[2]], stdin=stdin, stdout=stdout, stderr=stdout)
    time.sleep(3)
    send("admin\r")
    time.sleep(2)
    send(os.environ["SCVE_TEST_PASSWORD"] + "\r")
    sys.exit(p.wait(60))
