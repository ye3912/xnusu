# XnuSU Darwin compilation subset

[GitHub Actions](https://github.com/ye3912/xnusu/actions/workflows/ios.yml) uses the macOS runner's Xcode and iPhoneOS SDK with an arm64 iOS 16.0 deployment target. It compiles 32 versioned portable translation units plus the isolated Darwin watch registration adapter. The link check selects one revision per component.

The artifact contains object files, symbol and SDK probe tables, target layout IR, toolchain versions and a link-test library. SDK probe failures remain visible even when the portable subset builds. No deployment, provisioning, device access or privilege changes are performed.

Run on macOS with Xcode and Python 3.9+ from a clean checkout.

```sh
export IPHONEOS_SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
python3 ci/matrix.py build
python3 ci/build.py
```
