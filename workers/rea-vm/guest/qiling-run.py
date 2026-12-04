"""Governed Code M11 Qiling driver (guest image, /opt/governedcode/qiling/run.py).

Emulates a statically linked Linux ELF program of a non-native architecture
(aarch64, arm, mips, riscv64, x86) with Qiling and prints one line
"GOVERNED_CODE_EVT {json}" per observed system call of interest. Runs inside the
throwaway VM as the sample's unprivileged user; file system calls of the
emulated program resolve inside an empty per-architecture root directory.

usage: run.py SAMPLE ROOTFS SECONDS

Prints "GOVERNED_CODE_READY" once the emulator is loaded, just before the sample
runs: the guest gives the startup (Python imports, loading the program) its
own allowance and the sample its full time limit from that line on.
"""

import json
import struct
import sys
import time

from qiling import Qiling
from qiling.const import QL_ENDIAN, QL_INTERCEPT, QL_VERBOSE

T0 = time.time()


def emit(e):
    e["t_ms"] = int((time.time() - T0) * 1000)
    sys.stdout.write("GOVERNED_CODE_EVT " + json.dumps(e) + "\n")
    sys.stdout.flush()


def cstr(ql, addr):
    try:
        return ql.mem.string(addr)[:4096]
    except Exception:  # noqa: BLE001 - unreadable guest memory
        return ""


def sockaddr(ql, addr):
    try:
        raw = bytes(ql.mem.read(addr, 28))
    except Exception:  # noqa: BLE001
        return {}
    fmt = "<H" if ql.arch.endian == QL_ENDIAN.EL else ">H"
    fam = struct.unpack(fmt, raw[:2])[0]
    if fam == 2:
        port = struct.unpack(">H", raw[2:4])[0]
        return {"family": "AF_INET", "addr": ".".join(str(b) for b in raw[4:8]) + ":" + str(port)}
    if fam == 10:
        port = struct.unpack(">H", raw[2:4])[0]
        words = [format(struct.unpack(">H", raw[8 + i:10 + i])[0], "x") for i in range(0, 16, 2)]
        return {"family": "AF_INET6", "addr": "[" + ":".join(words) + "]:" + str(port)}
    if fam == 1:
        return {"family": "AF_UNIX", "path": raw[2:].split(b"\0")[0].decode("utf-8", "replace")}
    return {"family": "AF_" + str(fam)}


def signed(v, bits=64):
    try:
        v = int(v)
    except (TypeError, ValueError):
        return 0
    if v >= 1 << (bits - 1):
        v -= 1 << bits
    return v


def oflags(v):
    out = ["O_RDONLY"] if v & 3 == 0 else []
    for bit, name in ((1, "O_WRONLY"), (2, "O_RDWR"), (0x40, "O_CREAT"), (0x200, "O_TRUNC"), (0x400, "O_APPEND")):
        if v & bit:
            out.append(name)
    return "|".join(out)


def ret_of(a):
    r = signed(a[-1]) if a else 0
    e = {"ret": str(r)}
    if r < 0:
        e["errno"] = "E" + str(-r)
    return e


def on_path(name, path_idx, flags_idx=None):
    def cb(ql, *a):
        e = {"name": name, "path": cstr(ql, a[path_idx]) if len(a) > path_idx else ""}
        if flags_idx is not None and len(a) > flags_idx:
            e["flags"] = oflags(int(a[flags_idx]))
        e.update(ret_of(a))
        emit(e)

    return cb


def on_sock(name):
    def cb(ql, *a):
        e = {"name": name}
        if len(a) > 1:
            e.update(sockaddr(ql, a[1]))
        e.update(ret_of(a))
        emit(e)

    return cb


def on_connect_blocked(ql, sockfd, addr, addrlen, *rest):
    """The VM has no network: report the attempt and fail it like the
    kernel does (Qiling would otherwise raise on the host error)."""
    e = {"name": "connect", "ret": "-101", "errno": "ENETUNREACH"}
    e.update(sockaddr(ql, addr))
    if e.get("family") == "AF_UNIX":
        e["ret"], e["errno"] = "-2", "ENOENT"
        emit(e)
        return -2
    emit(e)
    return -101


def on_args(name):
    def cb(ql, *a):
        e = {"name": name, "flags": ",".join(str(signed(x)) for x in a[:-1][:3])}
        if name == "ptrace" and a and int(a[0]) == 0:
            e["flags"] = "PTRACE_TRACEME"
        e.update(ret_of(a))
        emit(e)

    return cb


def main():
    sample, rootfs, seconds = sys.argv[1], sys.argv[2], int(sys.argv[3])
    ql = Qiling([sample], rootfs, verbose=QL_VERBOSE.DISABLED)
    hooks = {
        "open": on_path("open", 0, 1),
        "openat": on_path("openat", 1, 2),
        "creat": on_path("creat", 0),
        "unlink": on_path("unlink", 0),
        "unlinkat": on_path("unlinkat", 1),
        "mkdir": on_path("mkdir", 0),
        "mkdirat": on_path("mkdirat", 1),
        "rename": on_path("rename", 0),
        "renameat": on_path("renameat", 1),
        "execve": on_path("execve", 0),
        "chmod": on_path("chmod", 0),
        "fchmodat": on_path("fchmodat", 1),
        "bind": on_sock("bind"),
        "sendto": on_sock("sendto"),
        "socket": on_args("socket"),
        "setuid": on_args("setuid"),
        "setgid": on_args("setgid"),
        "setreuid": on_args("setreuid"),
        "setresuid": on_args("setresuid"),
        "ptrace": on_args("ptrace"),
        "prctl": on_args("prctl"),
        "mount": on_path("mount", 1),
        "chroot": on_path("chroot", 0),
        "kill": on_args("kill"),
    }
    ql.os.set_syscall("connect", on_connect_blocked, QL_INTERCEPT.CALL)
    for name, cb in hooks.items():
        try:
            ql.os.set_syscall(name, cb, QL_INTERCEPT.EXIT)
        except Exception:  # noqa: BLE001 - not a syscall of this architecture
            pass
    # Loaded: the guest's time limit for the sample starts now (the imports
    # and loading above have their own startup allowance).
    sys.stdout.write("GOVERNED_CODE_READY\n")
    sys.stdout.flush()
    ql.run(timeout=seconds * 1_000_000)


if __name__ == "__main__":
    main()
