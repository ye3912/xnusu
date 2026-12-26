import os,csv
from pathlib import Path

def read(name):
    file=Path("build")/name
    return list(csv.DictReader(file.open())) if file.exists() else []

objects=read("objects.csv")
sdk=read("sdk.csv")
exports=read("exports.csv")
version=Path('build/toolchain.txt').read_text().splitlines()[2]
failed=[r['name'] for r in sdk if r['reference_probe']!='PASS' or r['link_probe'] not in ['N/A','default','-lbsm','-lxpc','-llaunch']]
linked=Path("build/libxnusu-check.dylib").exists()
summary=f"SDK {version} | {len(objects)}/33 objects | linked {linked} | {len(sdk)-len(failed)}/20 probes"
with open(os.environ['GITHUB_OUTPUT'],'a') as f:
    print('summary='+summary,file=f)
with open(os.environ['GITHUB_STEP_SUMMARY'],'a') as f:
    print("### "+summary+"\n",file=f)
    print("| Header | Name | Include | Reference | Link |\n|---|---|---|---|---|",file=f)
    for r in sdk:
        print('| '+' | '.join(r[k] for k in ('header','name','header_probe','reference_probe','link_probe'))+' |',file=f)
    print("\nSDK probe failures are diagnostic. No device execution or API approval is implied.",file=f)
    print("\n| Symbol | Default | -lbsm |\n|---|---|---|",file=f)
    for r in exports:
        print(f"| `{r['symbol']}` | {r['default_link']} | {r['bsm_link']} |",file=f)
    print("\nSymbol-only probes test addresses without declaring or calling the API.",file=f)
if len(sdk)!=20 or len(objects)!=33 or not linked:
    raise SystemExit(1)
