"""Independent SDK probes. A failed probe does not establish API privacy."""
from pathlib import Path as P
import csv, os, sys, subprocess as sp, tempfile
rows=[
('mach/mach_time.h','mach_continuous_time mach_timebase_info','System','C03'),
('sys/event.h','kqueue kevent #EVFILT_PROC #NOTE_EXIT #EV_DELETE','System','A01'),
('sys/un.h','#LOCAL_PEERTOKEN','System','A02'),
('sys/socket.h','#SO_NOSIGPIPE','System','A17'),
('sys/fcntl.h','#F_FULLFSYNC','System','A19'),
('bsm/libbsm.h','audit_token_to_pid audit_token_to_pidversion audit_token_to_auid audit_token_to_euid audit_token_to_asid','System,bsm','A03'),
('xpc/xpc.h','xpc_connection_create_mach_service xpc_connection_get_audit_token','System,xpc','A13/A14'),
('launch.h','launch_activate_socket','System,launch','A06'),
('sys/codesign.h','csops_audittoken','System','A01/A03'),
('unistd.h','csops_audittoken','System','A01/A03')]
sdk=os.environ.get('IPHONEOS_SDK')
out=P(sys.argv[1])
out.mkdir(parents=True,exist_ok=True)
with tempfile.TemporaryDirectory() as temp,(out/'sdk.csv').open('x',newline='') as f:
    w=csv.writer(f)
    w.writerow(['header','name','candidate_only','header_probe','reference_probe','link_probe','public_private','future_case'])
    src=P(temp)/'probe.c'
    obj=src.with_suffix('.o')
    log=[]
    def test(args):
        proc=sp.run(args,capture_output=True,text=True)
        if proc.returncode:log.append(str(args)+'\n'+proc.stderr)
        return proc.returncode==0
    for header,names,libs,case in rows:
        for name in names.split():
            base='UNKNOWN'
            ref=link='NOT_RUN'
            if sdk:
                common=['xcrun','--sdk','iphoneos','clang','-D_DARWIN_C_SOURCE','-target','arm64-apple-ios16.0','-isysroot',sdk,'-std=c11','-fblocks','-Werror','-Wunguarded-availability']
                pre=f'#include <{header}>\n'
                src.write_text(pre)
                base='PASS' if test(common+['-fsyntax-only',src]) else 'FAILED'
                if base=='PASS':
                    body=('int probe(void){return (int)('+name[1:]+');}' if name.startswith('#') else '__typeof__(&'+name+') probe = &'+name+';')
                    src.write_text(pre+body+'\n')
                    ref='PASS' if test(common+['-c',src,'-o',obj]) else 'FAILED'
                    if ref=='PASS' and not name.startswith('#'):
                        link='FAILED'
                        for lib in libs.split(','):
                            flags=[] if lib=='System' else ['-l'+lib]
                            if test(common+['-dynamiclib',obj,*flags,'-o',str(obj)+'.dylib']):
                                link='default' if not flags else flags[0]
                                break
            w.writerow([header,name.strip('#'),libs if not name.startswith('#') else 'N/A',base,ref,link if not name.startswith('#') else 'N/A','UNKNOWN',case])
    if log:(out/'sdk-errors.txt').write_text('\n'.join(log))
