"""Launch only the explicitly guarded clipboard integration test on a private station."""
import ctypes as c
import json
import os
from pathlib import Path
import subprocess
import uuid
from ctypes import wintypes as wt

class Startup(c.Structure):
    _fields_ = [("size",wt.DWORD),("reserved",wt.LPWSTR),("desktop",wt.LPWSTR),
                ("title",wt.LPWSTR),("fields",wt.DWORD*8),("show",wt.WORD),
                ("size2",wt.WORD),("reserved2",c.c_void_p),("handles",wt.HANDLE*3)]

class Process(c.Structure):
    _fields_ = [("process",wt.HANDLE),("thread",wt.HANDLE),("pid",wt.DWORD),("tid",wt.DWORD)]

def run_private(args):
    u=c.WinDLL("user32",use_last_error=True)
    k=c.WinDLL("kernel32",use_last_error=True)
    for fn in ["CreateWindowStationW","GetProcessWindowStation","CreateDesktopW"]:
        getattr(u,fn).restype=wt.HANDLE
    u.SetProcessWindowStation.argtypes=[wt.HANDLE]
    k.WaitForSingleObject.argtypes=[wt.HANDLE,wt.DWORD]
    k.GetExitCodeProcess.argtypes=[wt.HANDLE,c.POINTER(wt.DWORD)]
    k.CloseHandle.argtypes=[wt.HANDLE]
    u.CloseDesktop.argtypes=[wt.HANDLE]
    u.CloseWindowStation.argtypes=[wt.HANDLE]
    original=u.GetProcessWindowStation()
    name="RustClipTest"+uuid.uuid4().hex
    station=u.CreateWindowStationW(name,0,0x000F037F,None)
    if not original or not station or station==original or not u.SetProcessWindowStation(station):
        raise c.WinError(c.get_last_error())
    try:
        desktop=u.CreateDesktopW("ClipboardTest",None,None,0,0x000F01FF,None)
        if not desktop:
            raise c.WinError(c.get_last_error())
    finally:
        if not u.SetProcessWindowStation(original):
            raise c.WinError(c.get_last_error())
    si=Startup()
    si.size=c.sizeof(si)
    si.desktop=name+"\\ClipboardTest"
    info=Process()
    os.environ["RUSTCLIP_TEST_STATION"]=name
    print("Testing on",name,flush=True)
    cmd=c.create_unicode_buffer(subprocess.list2cmdline(args))
    if not k.CreateProcessW(str(args[0]),cmd,None,None,False,subprocess.CREATE_NO_WINDOW,
                            None,None,c.byref(si),c.byref(info)):
        raise c.WinError(c.get_last_error())
    try:
        if k.WaitForSingleObject(info.process,30000)!=0:
            raise TimeoutError("test process did not exit")
        status=wt.DWORD()
        if not k.GetExitCodeProcess(info.process,c.byref(status)):
            raise c.WinError(c.get_last_error())
        print("Private test exit code",status.value)
        return status.value
    finally:
        k.CloseHandle(info.thread)
        k.CloseHandle(info.process)
        u.CloseDesktop(desktop)
        u.CloseWindowStation(station)

if __name__=="__main__":
    os.chdir(Path(__file__).resolve().parents[1])
    messages=subprocess.check_output(["cargo","test","--workspace","--locked","--offline","--no-run","--message-format=json"],text=True,encoding="utf8")
    binary=next(msg["executable"] for msg in map(json.loads,messages.splitlines())
                if msg.get("target",{}).get("name")=="e2e_integration" and msg.get("executable"))
    test="e2e_live_windows_clipboard_privacy_and_antiloop"
    listing=subprocess.check_output([binary,"--list","--ignored"],text=True)
    if test+": test" not in listing:
        raise RuntimeError("missing guarded test")
    raise SystemExit(run_private([binary,"--ignored","--exact",test]))
