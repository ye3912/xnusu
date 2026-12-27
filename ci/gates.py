"""Evidence must belong to one reviewed build. Never consume flags from CLI."""
from pathlib import Path

BSM = tuple("audit_token_to_"+s for s in ("pid","pidversion","auid","euid","asid"))
NAMES = ("csops_audittoken","xpc_connection_get_audit_token",
         "xpc_connection_create_mach_service","launch_activate_socket")+BSM
DIMS = ("decl","available","link","runtime_p")
TARGET = "arm64-ios16.0/iphoneos18.5/public"

def gates(records, target):
    def valid(name):
        row=records.get(name,{})
        return all(row.get(k)==(target,True,"current") for k in DIMS)
    bits={name:int(valid(name)) for name in NAMES}
    if target==TARGET:
        bits["xpc_connection_create_mach_service"]=0
    bits["bsm"]=int(all(bits[n] for n in BSM))
    for n in BSM:
        bits[n]=bits["bsm"]
    return bits

def header(bits):
    lines=["// Frozen public-SDK build. Regenerate with ci/gates.py.", "#pragma once"]
    for n,v in bits.items():
        key="XU_ENABLE_"+n.upper()
        lines.extend(["#ifdef "+key, '#error "forbidden external capability override"',
                      "#endif", f"#define {key} {v}"])
    return "\n".join(lines)+"\n"

# No approved runtime records. No command-line or environment override.
FROZEN=header(gates({},TARGET))
if __name__=="__main__":
    Path("compat/xnu-8796/gates.h").write_text(FROZEN)
