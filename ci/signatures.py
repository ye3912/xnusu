"""Inspect Clang declarations only. No redeclarations or invocation."""
import csv
import json
import subprocess as sp
from pathlib import Path

groups = {
    "bsm/libbsm.h": ["audit_token_to_"+s for s in ("pid","pidversion","auid","euid","asid")],
    "launch.h": ["launch_activate_socket"],
    "xpc/xpc.h": ["xpc_connection_create_mach_service","xpc_connection_get_audit_token"],
    "sys/codesign.h": ["csops_audittoken"],
    "unistd.h": ["csops_audittoken"],
    "mach/mach_time.h": ["mach_continuous_time"],
}

def declaration(sdk, header, name):
    target = "arm64-apple-ios16.0" if sdk=="iphoneos" else "arm64-apple-macos13.0"
    cmd = ["xcrun","--sdk",sdk,"clang","-target",target,"-D_DARWIN_C_SOURCE",
           "-std=c11","-fblocks","-fsyntax-only","-x","c","-",
           "-Xclang","-ast-dump=json","-Xclang","-ast-dump-filter="+name]
    p=sp.run(cmd,input=f"#include <{header}>\n",text=True,capture_output=True)
    if p.returncode:
        return "INCLUDE_FAILED",""
    text=p.stdout.strip()
    types=set()
    while text:
        decl,end=json.JSONDecoder().raw_decode(text)
        text=text[end:].lstrip()
        if decl.get("kind")=="FunctionDecl" and decl.get("name")==name:
            types.add(decl["type"]["qualType"])
    if len(types)>1:
        raise RuntimeError(f"conflicting declarations for {name}")
    return ("FOUND",types.pop()) if types else ("NO_DECL","")

with Path("build/signatures.csv").open("w",newline="") as f:
    w=csv.writer(f)
    w.writerow(["sdk","sdk_version","header","name","ast","function_type"])
    for sdk in ("iphoneos","macosx"):
        version=sp.check_output(["xcrun","--sdk",sdk,"--show-sdk-version"],text=True).strip()
        for header,names in groups.items():
            for name in names:
                status,signature=declaration(sdk,header,name)
                if name=="mach_continuous_time" and status!="FOUND":
                    raise RuntimeError(f"missing AST control on {sdk}")
                w.writerow([sdk,version,header,name,status,signature])
