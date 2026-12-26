"""SDK metadata and link-only evidence. No prototypes or calls to probed functions."""
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

SDK = Path(os.environ["IPHONEOS_SDK"])
OUT = Path("build")
TARGET = "arm64-apple-ios16.0"
NAMES = ("_csops_audittoken", "_xpc_connection_get_audit_token",
         "_xpc_connection_create_mach_service", "_launch_activate_socket",
         "_audit_token_to_pid", "_audit_token_to_pidversion", "_audit_token_to_auid",
         "_audit_token_to_euid", "_audit_token_to_asid")
POS, NEG = "_mach_continuous_time", "_xnusu_missing_link_control_8796"
SYSTEM = "/usr/lib/libSystem.B.dylib"

def documents(path):
    # Only Apple's installed stub metadata, never project-supplied YAML.
    raw = path.read_bytes()
    docs = subprocess.check_output(["/usr/bin/ruby", "-ryaml", "-rjson", "-e",
        "puts JSON.generate(YAML.load_stream(STDIN.read))"], input=raw)
    return json.loads(docs)

def index():
    # Include embedded documents and separate sublibraries. Ignore other slices.
    found, edges, paths, seen = {}, {}, {}, set()
    lib = SDK / "usr/lib"
    root = lib / "libSystem.B.tbd"
    if not root.exists():
        root = lib / "libSystem.tbd"
    for path in [root, *sorted(lib.rglob("*.tbd"))]:
        if path.resolve() in seen:
            continue
        seen.add(path.resolve())
        data = path.read_bytes()
        if path != root and not re.search(rb'_(?:audit_token_to_\w+|csops_audittoken|xpc_connection_(?:create_mach_service|get_audit_token)|launch_activate_socket|mach_continuous_time)\b|reexported-libraries:', data):
            continue
        paths[str(path.relative_to(SDK))] = hashlib.sha256(data).hexdigest()
        for doc in documents(path):
            if not doc:
                continue
            if doc.get('tbd-version') != 4:
                raise ValueError(f"Unrecognized stub schema: {path.name}")
            if "arm64-ios" not in doc["targets"]:
                continue
            name = doc["install-name"]
            for block in doc.get("reexported-libraries", []):
                if "arm64-ios" in block["targets"]:
                    edges.setdefault(name,set()).update(block["libraries"])
            for section in ("exports","reexports"):
                for block in doc.get(section, []):
                    if "arm64-ios" not in block["targets"]:
                        continue
                    for kind in ("symbols","weak-symbols","thread-local-symbols"):
                        for sym in block.get(kind, []):
                            if sym in (*NAMES, POS, NEG) or sym.startswith("_audit_token_to_"):
                                found.setdefault(sym,set()).add((name,section,kind,str(path.relative_to(SDK))))
    reachable = {SYSTEM}
    while True:
        new = reachable.union(*(edges.get(n,set()) for n in reachable))
        if new == reachable:
            break
        reachable = new
    evidence = dict(scanned=len(seen), parsed_sha256=paths, root=SYSTEM,
                    reexports={k:sorted(edges.get(k,())) for k in sorted(reachable)},
                    matches={k:sorted(v) for k,v in sorted(found.items())})
    (OUT / "tbd.json").write_text(json.dumps(evidence,indent=2,sort_keys=True))
    return found, reachable

def link(tmp, sym, flags=()):
    # A data relocation forces an import without inventing an ABI or executing it.
    asm, image = tmp/"probe.s", tmp/"probe.dylib"
    asm.write_text(".data\n.p2align 3\n.globl _probe\n_probe:\n.quad "+sym+"\n")
    cmd=["xcrun","--sdk","iphoneos","clang","-target",TARGET,"-isysroot",str(SDK),
         "-dynamiclib","-Wl,-undefined,error","-Wl,-no_adhoc_codesign",str(asm),*flags,"-o",str(image)]
    p=subprocess.run(cmd,capture_output=True,text=True)
    if p.returncode:
        if flags:
            (OUT/(sym+".log")).write_text(p.stderr)
            return "LINK_FAILED", ""
        if sym not in p.stderr or "undefined" not in p.stderr.lower():
            raise RuntimeError(p.stderr)
        return "UNRESOLVED", ""
    imports=subprocess.check_output(["xcrun","nm","-um",image],text=True)
    lines=[line.strip() for line in imports.splitlines() if sym in line.split()]
    if len(lines)!=1:
        raise ValueError(imports)
    return "RESOLVED",lines[0]

def main():
    found,reach=index()
    rows=[]
    with tempfile.TemporaryDirectory() as tmp:
        for sym in [POS, NEG, *NAMES]:
            hits=found.get(sym,set())
            state,detail=link(Path(tmp),sym)
            visible=any(x[0] in reach for x in hits)
            if sym==POS and (not visible or state!="RESOLVED"):
                raise RuntimeError("positive control failed")
            if sym==NEG and (hits or state!="UNRESOLVED"):
                raise RuntimeError("negative control failed")
            if sym in NAMES:
                extra = link(Path(tmp),sym,["-lbsm"]) if sym.startswith("_audit_token_to_") else ("N/A","")
                rows.append([sym,";".join(sorted({x[0] for x in hits})),int(visible),state,detail,*extra])
            print(sym,visible,state,detail)
    with (OUT/"exports.csv").open("w",newline="") as f:
        w=csv.writer(f)
        w.writerow(["symbol","arm64_ios_stubs","in_system_tree","default_link","nm","bsm_link","bsm_nm"])
        w.writerows(rows)
if __name__=="__main__":
    main()
