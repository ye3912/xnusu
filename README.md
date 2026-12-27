# XnuSU Darwin compilation subset

[GitHub Actions](https://github.com/ye3912/xnusu/actions/workflows/ios.yml) uses the macOS runner's Xcode and iPhoneOS SDK with an arm64 iOS 16.0 deployment target. It compiles 32 versioned portable translation units plus the isolated Darwin watch registration adapter. The link check selects one revision per component.

The workflow selects Xcode 16.4 and checks for iPhoneOS 18.5. The artifact separates header and reference checks (`sdk.csv`), declaration types from each platform (`signatures.csv`), stub membership and link-only results (`tbd.json`, `exports.csv`). A successful address relocation does not establish API availability or a valid calling convention. The probes never invoke the symbols. The watch lifecycle test uses a host-only event fixture. No deployment, provisioning, device access or privilege changes are performed.

Run on macOS with Xcode and Python 3.9+ from a clean checkout.

```sh
export IPHONEOS_SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
python3 ci/matrix.py build
python3 ci/build.py
python3 ci/exports.py
python3 ci/signatures.py
```

## Compatibility contract r3

The build step also runs ci/compat.py. K01 audits a separate arm64 status
executable (status.map and status.json). K02 uses a deliberately absent
macOS fixture library and an independent blank-media status witness. K03/K04
check the disabled header and synthetic evidence combinations. K05/K06 in
watch.txt exercise the opaque hub with a replacement kevent implementation.
These checks do not run the iOS executable or verify device recovery.
