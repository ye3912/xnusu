#!/usr/bin/env python3
"""Offline verification and audit runner for XnuSU Darwin read-only xnusud (r3).

Runs on:
- Linux (GCC 12+ strict + ASan/UBSan): Target C (RDO01-RDO10, RDO12) x2,
  RDO11 source/symbol/dead-strip/forbidden-import audit, 10 capability macro
  override checks, and all 15 single-site negative controls (RN01-RN15).
- macOS (Xcode 16.4 CI): additionally builds & audits Target A (iOS ARM64
  Mach-O) and builds, audits & executes Target B (B-driver + B-service +
  B-service-deny) over real macOS kqueue and AF_UNIX streams.
"""
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess as sp
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if "XNUSU_RO_DIR" in os.environ:
    RO = Path(os.environ["XNUSU_RO_DIR"]).resolve()
elif (ROOT.parent / "ro" / "XnuSU-0.0.3").exists():
    RO = (ROOT.parent / "ro").resolve()
else:
    RO = ROOT.parent.resolve()

SRC = ROOT / "src"
TESTS = ROOT / "tests"
OUT_DIR = Path(os.environ.get("XNUSU_OUT_DIR", "")).resolve() if os.environ.get("XNUSU_OUT_DIR") else None

STORAGE_C = RO / "XnuSU-0.0.3" / "src" / "storage.c"
RECOVERY_INC = RO / "XnuSU-0.0.3" / "include"
WIRE_DIR = RO / "XnuSU-0.3.0" / "wire"
GATES_DIR = RO / "compat" / "xnu-8796"

CORE_SERVICE_UNITS = [
    "src/main_service.c",
    "src/service.c",
    "src/watch.c",
    "src/snapshot.c",
    "src/protocol.c",
    "ro/XnuSU-0.0.3/src/storage.c",
]
TARGET_A_UNITS = CORE_SERVICE_UNITS + ["src/provider_deny.c"]
TARGET_B_SERVICE_UNITS = CORE_SERVICE_UNITS + ["src/provider_fixture.c"]
TARGET_B_DENY_UNITS = CORE_SERVICE_UNITS + ["src/provider_deny.c"]

# §1.2 Exact shared minimum forbidden import set
FORBIDDEN_EXACT = {
    "csops_audittoken",
    "xpc_connection_get_audit_token",
    "xpc_connection_create_mach_service",
    "launch_activate_socket",
    "dlopen", "dlopen_preflight", "dlsym", "dladdr", "dlclose",
    "syscall", "fork", "vfork", "system", "popen",
    "socket", "socketpair", "bind", "listen", "connect", "connectx",
    "unlink", "unlinkat", "open", "openat", "creat",
    "rename", "renameat", "renameatx_np",
    "write", "pwrite", "writev", "pwritev",
    "truncate", "ftruncate", "mkdir", "mkdirat", "rmdir", "remove",
    "link", "linkat", "symlink", "symlinkat",
    "fopen", "fdopen", "freopen", "fwrite", "fputs", "puts",
    "putchar", "fputc", "printf", "fprintf", "dprintf",
    "vprintf", "vfprintf", "vdprintf", "perror", "syslog", "vsyslog",
}
FORBIDDEN_PREFIXES = ("audit_token_to_", "posix_spawn", "exec")
FORBIDDEN_LIVE_WRITE_SYMS = {"xr_publish", "xr_encode", "xur_factory_init"}

CAPABILITY_MACROS = [
    "XU_ENABLE_CSOPS_AUDITTOKEN",
    "XU_ENABLE_XPC_CONNECTION_GET_AUDIT_TOKEN",
    "XU_ENABLE_XPC_CONNECTION_CREATE_MACH_SERVICE",
    "XU_ENABLE_LAUNCH_ACTIVATE_SOCKET",
    "XU_ENABLE_AUDIT_TOKEN_TO_PID",
    "XU_ENABLE_AUDIT_TOKEN_TO_PIDVERSION",
    "XU_ENABLE_AUDIT_TOKEN_TO_AUID",
    "XU_ENABLE_AUDIT_TOKEN_TO_EUID",
    "XU_ENABLE_AUDIT_TOKEN_TO_ASID",
    "XU_ENABLE_BSM",
]

STRICT_FLAGS = [
    "-std=c11", "-Wall", "-Wextra", "-Wconversion", "-Wpedantic", "-Werror", "-O2"
]


def norm_sym(name: str) -> str:
    s = name.strip()
    if s.startswith("_"):
        s = s[1:]
    s = s.split("$")[0]
    s = s.split("@")[0]
    return s


def is_forbidden_import(raw: str) -> bool:
    n = norm_sym(raw)
    return n in FORBIDDEN_EXACT or n.startswith(FORBIDDEN_PREFIXES)


def audit_source_manifest(target_name: str, units: list[str]) -> None:
    if target_name == "A":
        if units != TARGET_A_UNITS:
            raise ValueError("RN07/units: Target A source manifest mismatch")
    elif target_name == "B-service":
        if units != TARGET_B_SERVICE_UNITS:
            raise ValueError("RN12/units: B-service source manifest mismatch")
    elif target_name == "B-service-deny":
        if units != TARGET_B_DENY_UNITS:
            raise ValueError("units: B-service-deny source manifest mismatch")
    else:
        raise ValueError(f"unknown target {target_name}")
    for u in units:
        if "b_driver" in u or "conformance" in u or "wire" in u:
            raise ValueError(f"RN12/driver-leak: forbidden unit {u} in {target_name}")


def audit_imports(raw_imports: list[str]) -> None:
    bad = [(raw, norm_sym(raw)) for raw in raw_imports if is_forbidden_import(raw)]
    if bad:
        raise ValueError(f"forbidden-imports: {bad}")


def audit_live_defined(raw_defined: list[str]) -> None:
    live = {norm_sym(s) for s in raw_defined}
    leaked = sorted(live & FORBIDDEN_LIVE_WRITE_SYMS)
    if leaked:
        raise ValueError(f"live-write-symbols: {leaked}")


def run_checked(cmd: list[str], cwd: Path | None = None) -> sp.CompletedProcess:
    p = sp.run(cmd, cwd=cwd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(
            f"Command failed ({p.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}"
        )
    return p


def check_capability_overrides(cc_cmd: list[str]) -> None:
    for macro in CAPABILITY_MACROS:
        p = sp.run(
            [
                *cc_cmd, *STRICT_FLAGS,
                f"-D{macro}=1",
                f"-I{SRC}", f"-I{GATES_DIR}", f"-I{RECOVERY_INC}",
                "-fsyntax-only", str(SRC / "provider_deny.c"),
            ],
            capture_output=True, text=True,
        )
        if p.returncode == 0 or "forbidden external capability override" not in p.stderr:
            raise AssertionError(
                f"Capability override {macro}=1 was not rejected!\n{p.stderr}"
            )


def run_negative_audit_controls() -> None:
    for bad_sym in ("_puts", "_write", "_socket", "_fork", "_dlsym",
                    "_csops_audittoken", "_audit_token_to_pid", "_execve"):
        try:
            audit_imports([bad_sym])
            raise AssertionError(f"Missed forbidden import {bad_sym}")
        except ValueError as e:
            assert "forbidden-imports" in str(e)

    try:
        audit_live_defined(["_main", "_xr_publish"])
        raise AssertionError("Missed live write symbol xr_publish")
    except ValueError as e:
        assert "live-write-symbols" in str(e)


def linux_dead_strip_and_symbol_audit(cc_cmd: list[str], tmp: Path) -> None:
    storage_o = tmp / "storage.o"
    run_checked([
        *cc_cmd, *STRICT_FLAGS, "-ffunction-sections", "-fdata-sections",
        f"-I{RECOVERY_INC}", "-c", str(STORAGE_C), "-o", str(storage_o),
    ])
    raw_storage_syms = {
        norm_sym(line.split()[-1])
        for line in run_checked(["nm", "-g", "--defined-only", str(storage_o)]).stdout.splitlines()
        if line.strip()
    }
    assert FORBIDDEN_LIVE_WRITE_SYMS.issubset(raw_storage_syms), (
        f"Expected raw storage.o to define write symbols, got {raw_storage_syms}"
    )

    darwin_stub_c = tmp / "linux_darwin_stub.c"
    darwin_stub_c.write_text(
        "#include <sys/event.h>\n"
        "int kqueue(void) { return -1; }\n"
        "int kevent(int q, const struct kevent *c, int nc, struct kevent *e, int ne, const struct timespec *t) "
        "{ (void)q;(void)c;(void)nc;(void)e;(void)ne;(void)t; return -1; }\n"
        "uint64_t mach_continuous_time(void) { return 0; }\n"
        "int mach_timebase_info(mach_timebase_info_data_t *i) { if(i){i->numer=1;i->denom=1;} return 0; }\n"
    )
    stub_o = tmp / "linux_darwin_stub.o"
    run_checked([
        *cc_cmd, *STRICT_FLAGS, "-ffunction-sections", "-fdata-sections",
        f"-I{TESTS / 'fixture_sys'}", "-c", str(darwin_stub_c), "-o", str(stub_o),
    ])

    for target_name, units in [
        ("A", TARGET_A_UNITS),
        ("B-service", TARGET_B_SERVICE_UNITS),
        ("B-service-deny", TARGET_B_DENY_UNITS),
    ]:
        audit_source_manifest(target_name, units)
        objs = [str(stub_o)]
        for u in units:
            src_path = STORAGE_C if u.startswith("ro/") else (ROOT / u)
            obj_path = tmp / f"{target_name}_{Path(u).stem}.o"
            run_checked([
                *cc_cmd, *STRICT_FLAGS, "-ffunction-sections", "-fdata-sections",
                f"-I{TESTS / 'fixture_sys'}", f"-I{SRC}", f"-I{GATES_DIR}", f"-I{RECOVERY_INC}",
                "-c", str(src_path), "-o", str(obj_path),
            ])
            objs.append(str(obj_path))

        out_bin = tmp / f"unstripped_{target_name}"
        run_checked([*cc_cmd, "-Wl,--gc-sections", *objs, "-o", str(out_bin)])

        undef_lines = run_checked(["nm", "-u", str(out_bin)]).stdout.splitlines()
        raw_imports = [line.split()[-1] for line in undef_lines if line.strip()]
        audit_imports(raw_imports)

        def_lines = run_checked(["nm", "-g", "--defined-only", str(out_bin)]).stdout.splitlines()
        raw_defined = [line.split()[-1] for line in def_lines if line.strip()]
        audit_live_defined(raw_defined)

    run_negative_audit_controls()


def darwin_build_and_audit_image(
    target_name: str, units: list[str], cc_cmd: list[str], work_dir: Path
) -> Path:
    audit_source_manifest(target_name, units)
    tdir = work_dir / target_name
    tdir.mkdir(parents=True, exist_ok=True)
    exe = tdir / "xnusud"
    link_map = tdir / "link.map"
    objs = []
    for u in units:
        src_path = STORAGE_C if u.startswith("ro/") else (ROOT / u)
        obj_path = tdir / f"{Path(u).stem}.o"
        cmd = [
            *cc_cmd, *STRICT_FLAGS,
            f"-I{SRC}", f"-I{GATES_DIR}", f"-I{RECOVERY_INC}",
            "-c", str(src_path), "-o", str(obj_path),
        ]
        run_checked(cmd)
        objs.append(str(obj_path))

    link_cmd = [*cc_cmd, *objs, "-Wl,-dead_strip", f"-Wl,-map,{link_map}", "-o", str(exe)]
    for arg in link_cmd:
        assert not (arg.startswith("@") or "bsm" in arg.lower() or arg.startswith(("-l", "-framework", "-Xlinker"))), (
            f"Forbidden link arg in {target_name}: {arg}"
        )
    run_checked(link_cmd)

    # Verify Mach-O 64-bit header, platform/minos, and sole LC_LOAD_DYLIB == /usr/lib/libSystem.B.dylib
    data = exe.read_bytes()
    magic, cputype, _, filetype, ncmds = struct.unpack_from("<5I", data)
    assert magic == 0xFEEDFACF and filetype == 2, f"{target_name}: bad Mach-O header"
    if target_name == "A":
        assert cputype == 0x0100000C, f"Target A must be ARM64, got {hex(cputype)}"
    else:
        exp_cpu = 0x0100000C if platform.machine() == "arm64" else 0x01000007
        assert cputype == exp_cpu, f"{target_name}: unexpected host cputype {hex(cputype)}"

    offset = 32
    loads = []
    build_ver = None
    for _ in range(ncmds):
        cmd_id, cmdsize = struct.unpack_from("<II", data, offset)
        assert 8 <= cmdsize <= len(data) - offset
        if cmd_id == 0x32:  # LC_BUILD_VERSION
            build_ver = struct.unpack_from("<II", data, offset + 8)
        if (cmd_id & 0x7FFFFFFF) in (12, 0x18, 0x1F, 0x20, 0x23):
            str_off = struct.unpack_from("<I", data, offset + 8)[0]
            path_str = data[offset + str_off : offset + cmdsize].split(b"\0")[0].decode()
            loads.append((cmd_id, path_str))
        offset += cmdsize

    if target_name == "A":
        assert build_ver == (2, 16 << 16), f"Target A must be iOS 16.0, got {build_ver}"
    else:
        assert build_ver and build_ver[0] == 1, f"{target_name} must be macOS, got {build_ver}"
    assert loads == [(12, "/usr/lib/libSystem.B.dylib")], f"{target_name}: unexpected dylib loads {loads}"

    undef = run_checked(["xcrun", "nm", "-u", "-j", str(exe)]).stdout.split()
    live = run_checked(["xcrun", "nm", "-U", "-j", str(exe)]).stdout.split()
    audit_imports(undef)
    audit_live_defined(live)

    map_txt = link_map.read_text()
    live_map = map_txt.split("# Dead Stripped Symbols:")[0]
    assert not re.search(r"\b_(xr_encode|xr_publish|xur_factory_init)\b", live_map), (
        f"{target_name}: live write symbol found in link.map"
    )

    sha = hashlib.sha256(data).hexdigest()
    audit_doc = {
        "target": target_name,
        "sha256": sha,
        "cputype": hex(cputype),
        "build_version": list(build_ver) if build_ver else None,
        "loads": loads,
        "imports": undef,
        "defined_count": len(live),
    }
    (tdir / "audit.json").write_text(json.dumps(audit_doc, indent=2) + "\n")
    print(f"RDO11 PASS {target_name} sha256={sha} imports={len(undef)} loads={[p for _, p in loads]}")
    return exe


def run_darwin_targets_a_and_b(work_dir: Path) -> None:
    ios_sdk = os.environ.get("IPHONEOS_SDK") or run_checked(
        ["xcrun", "--sdk", "iphoneos", "--show-sdk-path"]
    ).stdout.strip()
    mac_sdk = run_checked(["xcrun", "--sdk", "macosx", "--show-sdk-path"]).stdout.strip()

    ios_cc = [
        "xcrun", "--sdk", "iphoneos", "clang",
        "-target", "arm64-apple-ios16.0", "-isysroot", ios_sdk, "-D_DARWIN_C_SOURCE",
    ]
    mac_cc = [
        "xcrun", "--sdk", "macosx", "clang",
        "-isysroot", mac_sdk, "-D_DARWIN_C_SOURCE",
    ]

    # Verify raw storage.o on iOS ARM64 actually contains write symbols before dead-strip
    raw_storage_o = work_dir / "raw_storage_ios.o"
    run_checked([*ios_cc, *STRICT_FLAGS, f"-I{RECOVERY_INC}", "-c", str(STORAGE_C), "-o", str(raw_storage_o)])
    raw_syms = {norm_sym(s) for s in run_checked(["xcrun", "nm", "-U", "-j", str(raw_storage_o)]).stdout.split()}
    assert FORBIDDEN_LIVE_WRITE_SYMS.issubset(raw_syms), f"Unexpected raw iOS storage.o symbols: {raw_syms}"

    # Build & audit Target A (iOS ARM64 Mach-O), never executed
    darwin_build_and_audit_image("A", TARGET_A_UNITS, ios_cc, work_dir)
    # Build & audit Target B-service and B-service-deny (macOS host Mach-O)
    b_svc = darwin_build_and_audit_image("B-service", TARGET_B_SERVICE_UNITS, mac_cc, work_dir)
    b_deny = darwin_build_and_audit_image("B-service-deny", TARGET_B_DENY_UNITS, mac_cc, work_dir)

    # Build separate B-driver executable and execute real macOS multi-process kqueue/AF_UNIX test
    b_driver = work_dir / "B-driver"
    run_checked([*mac_cc, *STRICT_FLAGS, str(TESTS / "b_driver.c"), "-o", str(b_driver)])
    p = run_checked([str(b_driver), str(b_svc), str(b_deny)])
    print(p.stdout.strip())
    run_negative_audit_controls()


def run_target_c(cc_cmd: list[str], work_src: Path, work_tests: Path, tmp: Path,
                 extra_flags: list[str] | None = None) -> tuple[sp.CompletedProcess, sp.CompletedProcess]:
    flags = list(STRICT_FLAGS) + (extra_flags or [])
    wire_bin = tmp / "wire_conformance"
    run_checked([
        *cc_cmd, *flags, f"-I{WIRE_DIR}",
        str(work_tests / "wire_conformance.c"),
        str(WIRE_DIR / "wire.c"),
        str(WIRE_DIR / "utf8.c"),
        "-o", str(wire_bin),
    ])
    p_wire = sp.run([str(wire_bin)], capture_output=True, text=True)

    inc_flags = [f"-I{work_tests / 'shim_inc'}", f"-I{work_src}", f"-I{GATES_DIR}", f"-I{RECOVERY_INC}"]
    if sys.platform != "darwin":
        inc_flags.insert(0, f"-I{work_tests / 'fixture_sys'}")

    conf_bin = tmp / "conformance"
    run_checked([
        *cc_cmd, *flags, "-DXNUSU_TEST_SHIM=1",
        *inc_flags,
        str(work_src / "watch.c"),
        str(work_src / "snapshot.c"),
        str(work_src / "protocol.c"),
        str(work_src / "service.c"),
        str(STORAGE_C),
        str(work_tests / "conformance.c"),
        "-o", str(conf_bin),
    ])
    p_conf = sp.run([str(conf_bin)], capture_output=True, text=True)
    return p_wire, p_conf


def run_mutations_rn01_rn15(cc_cmd: list[str]) -> list[str]:
    results = []

    try:
        audit_source_manifest("A", CORE_SERVICE_UNITS + ["src/provider_fixture.c"])
        raise AssertionError("RN07 missed!")
    except ValueError as e:
        assert "RN07" in str(e)
        results.append("RN07 DETECTED: Target A manifest rejected provider_fixture.c")

    try:
        audit_source_manifest("B-service", TARGET_B_SERVICE_UNITS + ["tests/b_driver.c"])
        raise AssertionError("RN12 missed!")
    except ValueError as e:
        assert "RN12" in str(e)
        results.append("RN12 DETECTED: B-service manifest rejected b_driver.c")

    mutations = [
        (
            "RN01", "src/service.c",
            "    if (!validate_domain(&handoff.domain)) {\n        svc.exit_code = XN_EXIT_NOPERM;\n        cleanup_service(&svc);\n        return svc.exit_code;\n    }",
            "    (void)validate_domain(&handoff.domain);",
            "conf", "test_rdo02",
        ),
        (
            "RN02", "src/protocol.c",
            "        if (!buf || p->rx_len + n > XN_S_FRAME_LEN)\n            return XN_PROTO_DROP;",
            "        if (buf && n >= 4 && memcmp(buf, \"XNSU\", 4) == 0) { memcpy(p->tx, XN_HOLD, XN_S_FRAME_LEN); p->rx_done = true; p->tx_ready = true; return XN_PROTO_READY_TX; }\n        if (!buf || p->rx_len + n > XN_S_FRAME_LEN)\n            return XN_PROTO_DROP;",
            "conf", "test_rdo04",
        ),
        (
            "RN03", "src/watch.c",
            "    int rb = fcntl(fd, F_GETFD);\n    if (rb < 0 || !(rb & FD_CLOEXEC))\n        return false;",
            "    (void)fd;",
            "conf", "test_rdo06",
        ),
        (
            "RN04", "src/service.c",
            "        if (c->active && c->fd == (int)ev->ident && c->reg_id == rid)",
            "        if (c->active && c->fd == (int)ev->ident) { (void)rid; return c; } if (false)",
            "conf", "test_rdo07",
        ),
        (
            "RN05", "src/service.c",
            "            if (ev->filter == EVFILT_SIGNAL) {\n                enter_stopping(&svc, XN_EXIT_OK);\n                continue;\n            }",
            "            if (ev->filter == EVFILT_SIGNAL) {\n                size_t dummy = 0; handle_one_send(&svc, &dummy);\n                enter_stopping(&svc, XN_EXIT_OK);\n                continue;\n            }",
            "conf", "test_rdo08",
        ),
        (
            "RN06", "src/snapshot.c",
            "        // §5.2: Mask uncommitted PREPARED target slot trailer in memory copy BEFORE xur_read.\n        proj.slot[other][XR_BYTES - 1] = 0;",
            "        (void)other;",
            "conf", "test_rdo10",
        ),
        (
            "RN08", "tests/wire_conformance.c",
            "        if (!ctx->inventory_known)\n            cause = 1u;\n        else if (ctx->gate_closed || ctx->frozen)\n            cause = 2u;",
            "        if (ctx->gate_closed || ctx->frozen)\n            cause = 2u;\n        else if (!ctx->inventory_known)\n            cause = 1u;",
            "wire", "val(&out, 28) == 1u",
        ),
        (
            "RN09", "src/watch.c",
            "    if (consumed)\n        return WATCH_PROGRESS;",
            "    if (consumed)\n        return WATCH_EMPTY;",
            "conf", "test_rdo09",
        ),
        (
            "RN10", "src/service.c",
            "    // Budget exhausted without fresh EMPTY: zero sends this pass, zero-wait next pass.\n    svc->need_zero_wait = true;\n    return false;",
            "    svc->need_zero_wait = false;\n    return true;",
            "conf", "test_rdo09",
        ),
        (
            "RN11", "src/service.c",
            "                if (ev->flags & EV_EOF)\n                    c->peer_read_eof = true;",
            "                if (ev->flags & EV_EOF)\n                    c->peer_err = true;",
            "conf", "run_ping_scenario",
        ),
        (
            "RN13", "src/service.c",
            "    if (rc != 0 || tlen != (socklen_t)sizeof(token)) {",
            "    if (rc != 0) {",
            "conf", "test_rdo02",
        ),
        (
            "RN14", "src/service.c",
            "        xn_snapshot_invalidate_media(&svc->snap);",
            "        (void)&svc->snap;",
            "conf", "test_rdo12",
        ),
        (
            "RN15", "src/service.c",
            "    struct sigaction sa;\n    memset(&sa, 0, sizeof(sa));\n    sa.sa_handler = on_stop_signal;\n    sigemptyset(&sa.sa_mask);\n    sa.sa_flags = 0; // explicitly NO SA_RESTART\n    if (sigaction(SIGINT, &sa, NULL) != 0 ||\n        sigaction(SIGTERM, &sa, NULL) != 0) {\n        svc->exit_code = XN_EXIT_SYSERR;\n        return false;\n    }\n\n    struct kevent sig_evs[2];\n    EV_SET(&sig_evs[0], SIGINT, EVFILT_SIGNAL, EV_ADD | EV_ENABLE, 0, 0, NULL);\n    EV_SET(&sig_evs[1], SIGTERM, EVFILT_SIGNAL, EV_ADD | EV_ENABLE, 0, 0, NULL);\n    if (kevent(svc->main_kq, sig_evs, 2, NULL, 0, NULL) != 0) {\n        svc->exit_code = XN_EXIT_SYSERR;\n        return false;\n    }",
            "    struct kevent sig_evs[2];\n    EV_SET(&sig_evs[0], SIGINT, EVFILT_SIGNAL, EV_ADD | EV_ENABLE, 0, 0, NULL);\n    EV_SET(&sig_evs[1], SIGTERM, EVFILT_SIGNAL, EV_ADD | EV_ENABLE, 0, 0, NULL);\n    if (kevent(svc->main_kq, sig_evs, 2, NULL, 0, NULL) != 0) {\n        svc->exit_code = XN_EXIT_SYSERR;\n        return false;\n    }\n\n    struct sigaction sa;\n    memset(&sa, 0, sizeof(sa));\n    sa.sa_handler = on_stop_signal;\n    sigemptyset(&sa.sa_mask);\n    sa.sa_flags = 0;\n    if (sigaction(SIGINT, &sa, NULL) != 0 ||\n        sigaction(SIGTERM, &sa, NULL) != 0) {\n        svc->exit_code = XN_EXIT_SYSERR;\n        return false;\n    }",
            "conf", "test_rdo08",
        ),
    ]

    for rn_id, rel_file, old, new, which, expect_token in mutations:
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            shutil.copytree(SRC, tmp / "src")
            shutil.copytree(TESTS, tmp / "tests")
            target_file = tmp / rel_file
            txt = target_file.read_text()
            assert old in txt, f"{rn_id}: pattern not found in {rel_file}"
            target_file.write_text(txt.replace(old, new, 1))
            p_wire, p_conf = run_target_c(cc_cmd, tmp / "src", tmp / "tests", tmp)
            p = p_wire if which == "wire" else p_conf
            if p.returncode == 0 or expect_token not in p.stderr:
                raise AssertionError(
                    f"{rn_id} NOT caught by {expect_token}! rc={p.returncode}\n"
                    f"stdout={p.stdout}\nstderr={p.stderr}"
                )
            first_line = p.stderr.strip().splitlines()[-1]
            results.append(f"{rn_id} DETECTED: {first_line}")

    return sorted(results)


def main() -> None:
    if sys.platform == "darwin":
        cc_cmd = ["xcrun", "--sdk", "macosx", "clang", "-D_DARWIN_C_SOURCE"]
    else:
        cc_cmd = ["gcc"]
    print(f"Host: {platform.system()} {platform.machine()} | Compiler: {' '.join(cc_cmd)}")
    print(f"RO sealed dir: {RO}")

    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        # 1. Target C strict pass x2
        for run_idx in (1, 2):
            p_wire, p_conf = run_target_c(cc_cmd, SRC, TESTS, tmp)
            assert p_wire.returncode == 0, p_wire.stderr
            assert p_conf.returncode == 0, p_conf.stderr
            if run_idx == 1:
                print(p_wire.stdout.strip())
                print(p_conf.stdout.strip())
        print("Target C strict (-std=c11 -Wall -Wextra -Wconversion -Wpedantic -Werror -O2): 2/2 PASS")

        # 2. Target C ASan + UBSan pass
        p_wire_s, p_conf_s = run_target_c(
            cc_cmd, SRC, TESTS, tmp,
            ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-g", "-O1"],
        )
        assert p_wire_s.returncode == 0, p_wire_s.stderr
        assert p_conf_s.returncode == 0, p_conf_s.stderr
        print("Target C ASan+UBSan: PASS")

        # 3. RDO11 capability macro override checks + dead-strip + §1.2 forbidden import audit
        check_capability_overrides(cc_cmd)
        if sys.platform == "darwin":
            out_work = OUT_DIR if OUT_DIR else (tmp / "darwin_out")
            out_work.mkdir(parents=True, exist_ok=True)
            run_darwin_targets_a_and_b(out_work)
            print("Target A (iOS ARM64 Mach-O) & Target B (macOS real kqueue): PASS")
        else:
            linux_dead_strip_and_symbol_audit(cc_cmd, tmp)
            print("RDO11 PASS (Linux ELF audit: 10/10 gate overrides rejected, dead-strip 0 live write syms, 0 forbidden imports)")
            print("Target A (iOS ARM64 Mach-O) & Target B (macOS real kqueue): NOT_RUN (requires macOS / Xcode 16.4)")

    # 4. All 15 single-site negative control mutations (RN01-RN15)
    rn_results = run_mutations_rn01_rn15(cc_cmd)
    for line in rn_results:
        print(line)
    print(f"Negative controls RN01-RN15: {len(rn_results)}/15 DETECTED")


if __name__ == "__main__":
    main()
