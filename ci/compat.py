"""K01-K04 offline acceptance. Only the macOS host fixtures are executed."""
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess as sp
import sys
import tempfile
from gates import BSM, DIMS, FROZEN, NAMES, TARGET, gates

ROOT=Path("compat/xnu-8796")
OUT=Path("build")
UNITS=[ROOT/"status.c",Path("XnuSU-0.0.3/src/storage.c")]
SYSTEM="/usr/lib/libSystem.B.dylib"
FLAGS=["-std=c11","-Wall","-Wextra","-Wconversion","-Wpedantic","-Werror",
       "-O2","-IXnuSU-0.0.3/include"]
FORBIDDEN=set(NAMES)|{"dlsym","dlopen","fork","vfork","posix_spawn","system","popen"}

def require(condition, label):
    if not condition:
        raise ValueError(label)

def reject(label, fn, *args):
    try:
        fn(*args)
    except ValueError as e:
        if str(e)==label:
            return
        raise
    raise AssertionError("missed "+label)

def audit(units,args,linkmap,loads,imports):
    require(units==UNITS,"units")
    require(not any("bsm" in a.lower() or a.startswith("@") for a in args),"args")
    entries=re.findall(r"^\[\s*\d+\]\s+(.+)$",linkmap.split("# Sections:")[0],re.M)
    sdk=args[args.index("-isysroot")+1]
    expected=["linker synthesized",sdk+"/usr/lib/libSystem.tbd",
              "/usr/lib/system/libsystem_c.dylib"]
    expected.extend(a for a in args if a.endswith(".o"))
    require(len(expected)==7 and sorted(entries)==sorted(set(expected)),"map")
    require(loads==[(12,SYSTEM)],"loads")
    names=[s.removeprefix("_").split("$")[0] for s in imports]
    require(not any(n in FORBIDDEN or n.startswith(("exec","posix_spawn")) for n in names),"imports")

def libraries(binary):
    data=binary.read_bytes()
    magic,cpu,_,kind,count=struct.unpack_from("<5I",data)
    require((magic,cpu,kind)==(0xfeedfacf,0x100000c,2),"executable")
    offset=32
    ios=False
    result=[]
    for _ in range(count):
        cmd,size=struct.unpack_from("<II",data,offset)
        require(size>=8 and offset+size<=len(data),"bounds")
        if cmd==0x32:
            ios=struct.unpack_from("<2I",data,offset+8)==(2,16<<16)
        if cmd & 0x7fffffff in (12,0x18,0x1f,0x20,0x23):
            pos=struct.unpack_from("<I",data,offset+8)[0]
            result.append((cmd,data[offset+pos:offset+size].split(b"\0")[0].decode()))
        offset+=size
    require(ios,"target")
    return result

def target_build(tmp):
    cc=["xcrun","--sdk","iphoneos","clang","-target","arm64-apple-ios16.0",
        "-isysroot",os.environ["IPHONEOS_SDK"],*FLAGS]
    commands=[]
    objs=[]
    for src in UNITS:
        obj=tmp/(src.stem+".o")
        commands.append(cc+["-c",str(src),"-o",str(obj)])
        objs.append(str(obj))
    binary=OUT/"status-check"
    mapfile=OUT/"status.map"
    commands.append(cc+objs+["-Wl,-dead_strip","-Wl,-no_adhoc_codesign",
                              "-Wl,-map,"+str(mapfile),"-o",str(binary)])
    for cmd in commands:
        sp.run(cmd,check=True)
    loads=libraries(binary)
    imports=sp.check_output(["xcrun","nm","-u","-j",binary],text=True).split()
    (OUT/"status.json").write_text(json.dumps(dict(commands=commands,loads=loads,imports=imports),indent=2))
    args=sum(commands,[])
    linkmap=mapfile.read_text()
    audit(UNITS,args,linkmap,loads,imports)
    reject("units",audit,UNITS+[Path("other.c")],args,linkmap,loads,imports)
    reject("args",audit,UNITS,args+["-weak-lbsm"],linkmap,loads,imports)
    reject("map",audit,UNITS,args,"[ 33] extra.a(member.o)\n"+linkmap,loads,imports)
    for cmd in (12,0x80000018,0x8000001f):
        reject("loads",audit,UNITS,args,linkmap,loads+[(cmd,"/usr/lib/libbsm.0.dylib")],imports)
    for n in NAMES:
        reject("imports",audit,UNITS,args,linkmap,loads,imports+["_"+n])
    print("K01 PASS iOS load list",loads,"15 audit mutations rejected")

def host(tmp,cc):
    # The missing library is a synthetic host-only dependency.
    dummy=tmp/"stub.dylib"
    client=tmp/"requires-library"
    status=tmp/"status"
    sp.run(cc+["-dynamiclib","-install_name","@loader_path/fixture-only.dylib",
               "-x","c","-","-o",dummy],input="int witness(void){return 1;}\n",text=True,check=True)
    sp.run(cc+["-x","c","-","-x","none",dummy,"-o",client],
           input='#include <stdio.h>\nint witness(void); int main(void){puts("entered");return !witness();}\n',
           text=True,check=True)
    fail=sp.run([client],cwd=tmp,capture_output=True,text=True)
    require(fail.returncode!=0 and not fail.stdout and "fixture-only.dylib" in fail.stderr
            and "dyld" in fail.stderr,"pre-main failure")
    print("K02 observed",fail.stderr.splitlines()[0])
    sp.run(cc+FLAGS+UNITS+["-o",status],check=True)
    require(sp.check_output([status],text=True).strip()=="status-only CLOSED_GATE inventory=unknown storage=blank","status")
    shutil.copyfile(dummy,tmp/"fixture-only.dylib")
    require(sp.check_output([client],text=True).strip()=="entered","positive control")
    print("K02 PASS macOS synthetic missing library, independent status and positive control")

def gate_tests(cc):
    require((ROOT/"gates.h").read_text()==FROZEN and not any(gates({},TARGET).values()),"public lock")
    good={n:{k:("fixture",True,"current") for k in DIMS} for n in NAMES}
    require(all(gates(good,"fixture").values()),"positive control")
    for n in NAMES:
        for k in DIMS:
            for bad in (None,("wrong",True,"current"),("fixture",False,"current"),("fixture",True,"expired")):
                record={**good,n:{**good[n],k:bad}}
                bits=gates(record,"fixture")
                require(not bits[n],"dimension")
                if n in BSM:
                    require(not any(bits[t] for t in (*BSM,"bsm")),"atomic BSM")
    n="xpc_connection_create_mach_service"
    require(not gates({n:{k:(TARGET,True,"current") for k in DIMS}},TARGET)[n],"unavailable")
    for n in (*NAMES,"bsm"):
        p=sp.run(cc+FLAGS+["-DXU_ENABLE_"+n.upper()+"=1","-fsyntax-only",UNITS[0]],capture_output=True,text=True)
        require(p.returncode!=0 and "forbidden external capability override" in p.stderr,"override")
    print("K03 PASS 144 evidence mutations, unavailable guard, 10 macro overrides rejected")
    print("K04 PASS 80 BSM cases within K03, no decoder or identity allocator linked")

if __name__=="__main__":
    with tempfile.TemporaryDirectory() as d:
        temp=Path(d).resolve()
        if sys.platform=="darwin":
            compiler=["xcrun","--sdk","macosx","clang"]
            target_build(temp)
            host(temp,compiler)
        else:
            compiler=["cc"]
            print("K01/K02 NOT_RUN (requires Xcode)")
        gate_tests(compiler)
