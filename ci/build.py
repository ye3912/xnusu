"""Compile versioned units independently with the selected Xcode iPhoneOS SDK."""
import csv
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess as sp
import sys

out = Path("build")
out.mkdir(exist_ok=True)
sdk = os.environ["IPHONEOS_SDK"]
cc = ["xcrun", "--sdk", "iphoneos", "clang", "-target", "arm64-apple-ios16.0",
      "-isysroot", sdk, "-D_DARWIN_C_SOURCE", "-std=c11", "-Wall", "-Wextra",
      "-Wpedantic", "-Wconversion", "-Werror", "-O2"]
base = ["XnuSU-0.0.1", "XnuSU-0.0.2", "XnuSU-0.0.3"]
latest = "XnuSU-0.3.0"
units = sorted(Path(".").glob("XnuSU-*/**/*.c"))
if len(units) != 32:
    sys.exit(f"Unexpected core source count {len(units)}")
units.append(Path("darwin/watch.c"))
forbidden = re.compile(r"pidfd_\w+|accept4|pipe2|getrandom|prctl|epoll_\w+|eventfd|signalfd|timerfd_\w+|syscall|clone\w*|__errno_location|fork|vfork|posix_spawn\w*|exec\w*|system|popen")

def includes(version):
    if version == "XnuSU-platform":
        return includes(latest) + ["-IXnuSU-0.0.3/src"]
    return ["-I"+v+"/include" for v in [version]+base] + ["-I"+version+"/wire"]

def audit(obj):
    raw = obj.read_bytes()
    magic, cpu, _, kind, ncmds = struct.unpack_from("<5I", raw)
    if (magic,cpu,kind) != (0xfeedfacf,0x100000c,1):
        raise ValueError("not an arm64 Mach-O object")
    pos = 32
    ios = False
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II",raw,pos)
        if cmd == 0x32:
            ios = struct.unpack_from("<II",raw,pos+8) == (2, 16 << 16)
        pos += size
    if not ios:
        raise ValueError("missing LC_BUILD_VERSION iOS 16.0")
    symbols = sp.check_output(["xcrun","nm","-u","-j",obj],text=True).split()
    bad = [s for s in symbols if forbidden.fullmatch(s.removeprefix("_").split("$")[0])]
    if bad:
        raise ValueError(f"forbidden imports {bad}")
    return symbols

rows = []
errors = []
for src in units:
    obj = out/("-".join(src.with_suffix("").parts)+".o")
    try:
        if re.search(r"\b(CLOCK_BOOTTIME|SO_PEERCRED|PR_SET_PDEATHSIG|SYS_pidfd_open)\b",src.read_text()):
            raise ValueError("Linux-specific macro")
        sp.run(cc+includes(src.parts[0])+["-c",src,"-o",obj],check=True)
        symbols = audit(obj)
        rows.append([str(src),obj.name,hashlib.sha256(obj.read_bytes()).hexdigest()," ".join(symbols)])
    except (ValueError,sp.CalledProcessError) as e:
        errors.append(str(src))
        print(f"::error file={src}::{e}")
with (out/"objects.csv").open("w",newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["source","object","sha256","undefined"])
    writer.writerows(rows)
print(f"Passed {len(rows)}/{len(units)}. Failed {errors}")
if errors:
    sys.exit(1)
sp.run(cc+includes(latest)+["-S","-emit-llvm","ci/layout.c","-o",out/"layout.ll"],check=True)
# Only the current non-duplicated closure goes into the link check.
link = [out/name for src,name,_,_ in rows if src.startswith((*base,latest,"XnuSU-platform","darwin/"))
        and not src.endswith(("/bridge.c","/adapter.c"))]
sp.run(cc+["-dynamiclib","-Wl,-no_adhoc_codesign",*link,"-o",out/"libxnusu-check.dylib"],check=True)
sp.run(["xcrun","otool","-L",out/"libxnusu-check.dylib"],check=True)

# Keep the independent status image out of the 33-object library closure.
sp.run([sys.executable, "-B", "ci/compat.py"], check=True)
