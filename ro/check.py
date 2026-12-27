"""Separate deployment and host images. No iOS binary is ever executed."""
from pathlib import Path
import hashlib, json, os, re, struct, subprocess as sp, sys, tempfile
import resource
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
out=Path("build/ro")
apple=sys.platform=="darwin"
flags=["-std=c11","-Wall","-Wextra","-Wconversion","-Wpedantic","-Werror",
       "-O2","-Iro","-IXnuSU-0.0.3/include","-IXnuSU-0.0.3/src","-IXnuSU-0.3.0/wire",
       "-Icompat/xnu-8796"]
host=(["xcrun","--sdk","macosx","clang","-D_DARWIN_C_SOURCE"] if apple else [os.getenv("CC","clang")])+flags
storage="XnuSU-0.0.3/src/storage.c"
wire=["XnuSU-0.3.0/wire/"+n+".c" for n in ["wire","utf8"]]
common=["ro/service.c","ro/core.c","ro/watch.c",storage]
driver="ro/tests/driver.c"
proof="ro/tests/proof.c"
deny="ro/none.c"
safe=set("""accept getsockname getsockopt setsockopt recv send close fcntl sigaction
sigprocmask sigpending sigemptyset sigaddset sigismember kqueue kevent mach_continuous_time
mach_timebase_info calloc free memcpy memcmp memset bzero memmove __error __stack_chk_fail
__stack_chk_guard __chkstk_darwin __memcpy_chk __memset_chk bcmp""".split())
system="/usr/lib/libSystem.B.dylib"

def need(valid,reason):
    if not valid:
        raise ValueError(reason)

def negative(tag,fn,*args):
    try:
        fn(*args)
    except ValueError as ex:
        if str(ex)==tag:
            print(tag,"rejected")
            return
        raise
    raise AssertionError(tag)

def sources(name,units):
    if driver in units:
        raise ValueError("RN12")
    if name!="B" and proof in units:
        raise ValueError("RN07")
    need(units==common+[proof if name=="B" else deny],"units")

def norm(s):
    return s.removeprefix("_").split("$")[0]

def imports(symbols):
    bad=[s for s in symbols if norm(s) not in safe]
    if bad:
        print("unapproved",bad)
        raise ValueError("imports")

def defined(symbols):
    need(not {norm(n) for n in symbols}.intersection(
        ["xr_encode","xr_publish","xur_factory_init","xur_apply","acquire_epoch","main_driver"]),"live writer")

def image(name,cc,sdk):
    units=common+[proof if name=="B" else deny]
    sources(name,units)
    folder=out/name
    folder.mkdir(parents=True,exist_ok=True)
    exe=folder/"xnusud"
    mp=folder/"link.map"
    objs=[]
    commands=[]
    for src in units:
        obj=str((folder/(Path(src).stem+".o")).resolve())
        commands.append(cc+["-c",src,"-o",obj])
        objs.append(obj)
    commands.append(cc+objs+["-Wl,-dead_strip","-Wl,-map,"+str(mp),"-o",str(exe)])
    for cmd in commands:
        need(not any(a.startswith("@") or "bsm" in a.lower() or a.startswith(("-l","-framework","-Xlinker")) for a in cmd),"args")
        sp.run(cmd,check=True)
    data=exe.read_bytes()
    magic,cpu,_,kind,count=struct.unpack_from("<5I",data)
    need(magic==0xfeedfacf and kind==2 and cpu==(0x100000c if name=="A" or os.uname().machine=="arm64" else 0x1000007),"mach")
    offset=32
    loads=[]
    version=None
    for _ in range(count):
        cmd,size=struct.unpack_from("<II",data,offset)
        need(8<=size<=len(data)-offset,"bounds")
        if cmd==0x32:
            version=struct.unpack_from("<II",data,offset+8)
        if (cmd & 0x7fffffff) in (12,0x18,0x1f,0x20,0x23):
            pos=struct.unpack_from("<I",data,offset+8)[0]
            loads.append((cmd,data[offset+pos:offset+size].split(b"\0")[0].decode()))
        offset+=size
    def nm(opt):
        return sp.check_output(["xcrun","nm",opt,"-j",exe],text=True).split()
    undefined,live=nm("-u"),nm("-U")
    text=mp.read_text()
    entries=re.findall(r"^\[\s*\d+\]\s+(.+)$",text.split("# Sections:")[0],re.M)
    evidence=dict(units=units,commands=commands,entries=entries,loads=loads,version=version,
                  imports=undefined,defined=live,sha256=hashlib.sha256(data).hexdigest())
    (folder/"audit.json").write_text(json.dumps(evidence,indent=2))
    print(name,entries,loads,undefined)
    need(version==(2,16<<16) if name=="A" else version and version[0]==1,"target")
    need(loads==[(12,system)],"loads")
    imports(undefined)
    defined(live)
    mapping=text.split("# Dead Stripped Symbols:")[0]
    need(not re.search(r"\b_(xr_encode|xr_publish|xur_factory_init|xur_apply)\b",mapping),"live mapping")
    allowed={"linker synthesized",sdk+"/usr/lib/libSystem.tbd",*objs}
    allowed.update("/usr/lib/system/"+n+".dylib" for n in ["libsystem_c","libsystem_kernel","libsystem_malloc","libsystem_platform","libdyld"])
    need(set(entries)<=allowed and set(objs)<=set(entries),"link map")
    print("RDO11 PASS",name,evidence["sha256"])
    return exe.resolve()

def build(cc,files,path):
    sp.run(cc+list(map(str,files))+["-o",str(path)],check=True)
    return path

def suites(tmp):
    cases=["ro/tests/cases.c","ro/core.c",storage,*wire]
    hub=["ro/tests/drain.c","ro/watch.c"]
    fixture=host+["-Dfcntl=fake_flags","-Ici/fixture"]
    for cc,files in [(host,cases),(fixture,hub)]:
        sp.run([build(cc,files,tmp/"case")],check=True,timeout=10)
    changes={
      1:("d.boot && d.epoch &&","d.boot &&"),
      2:('if (memcmp(c->data,"XH01PING",c->rx))','if (memcmp(c->data,"XNSUPING",c->rx) && c->rx==4)'),
      3:("!(readback & FD_CLOEXEC)","false"),
      4:("key==cookie","(cookie!=0)"),
      5:("!stopped && !c->dead","(stopped || !stopped) && !c->dead"),
      6:("copy.slot[1-s->head][XR_BYTES-1]=0;","(void)copy;"),
      8:("inventory?2u:1u","inventory?2u:2u"),
      9:("return rc ? PROGRESS : EMPTY;","return EMPTY;"),
      10:("return false; // exhausted","return true; // exhausted"),
      11:("if (c->rx!=8) return DROP;","if (c->rx<=8) return DROP;"),
      13:("n==32","n>=31"),
      14:("if (changed || !trusted)","if (changed && !trusted)"),
      15:("step(ctx,HANDLER) && step(ctx,REGISTER_SIGNALS)","step(ctx,REGISTER_SIGNALS) && step(ctx,HANDLER)")}
    for index,(a,b) in changes.items():
        tag=f"RN{index:02d}"
        is_hub=index in (3,9,10)
        files=(hub if is_hub else cases).copy()
        at=0 if index==8 else 1
        src=Path(files[at]).read_text()
        need(src.count(a)==1,tag)
        mutant=tmp/(tag+".c")
        mutant.write_text(src.replace(a,b))
        files[at]=mutant
        path=build(fixture if is_hub else host,files,tmp/tag)
        r=sp.run([path],capture_output=True,text=True,timeout=10)
        need(r.returncode!=0 and tag in r.stderr.split("file ")[0] and "Assertion" in r.stderr,
             tag+" unexpected: "+r.stderr)
        print(tag,"detected",r.stderr.strip().splitlines()[0])
    negative("RN07",sources,"A",common+[proof])
    negative("RN12",sources,"B",common+[proof,driver])
    for sym in ("_puts","_write","_listen","_dlopen","_socket","_fork","_audit_token_to_pid"):
        negative("imports",imports,[sym])
    negative("live writer",defined,["_xr_publish"])

if __name__=="__main__":
    with tempfile.TemporaryDirectory() as d:
        tmp=Path(d).resolve()
        if apple:
            sdk=os.environ["IPHONEOS_SDK"]
            mac=sp.check_output(["xcrun","--sdk","macosx","--show-sdk-path"],text=True).strip()
            ios=["xcrun","--sdk","iphoneos","clang","-target","arm64-apple-ios16.0","-isysroot",sdk,"-D_DARWIN_C_SOURCE"]+flags
            image("A",ios,sdk)
            b=image("B",host+["-isysroot",mac],mac)
            reject=image("reject",host+["-isysroot",mac],mac)
            sp.run([build(host,[driver],tmp/"B-driver"),b,reject],check=True,timeout=40)
            sp.run([build(host,["ro/tests/exit.c","ro/watch.c"],tmp/"exit-test")],check=True,timeout=10)
        suites(tmp)
        print("PASS", "Darwin offline" if apple else "portable fixtures only")
