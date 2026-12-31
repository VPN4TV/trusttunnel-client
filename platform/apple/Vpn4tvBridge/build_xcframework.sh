#!/bin/bash
# VPN4TV: builds VPN4TVTrustTunnel.xcframework from this tree, one slice at a time.
#
#   platform/apple/Vpn4tvBridge/build_xcframework.sh                 # every slice
#   platform/apple/Vpn4tvBridge/build_xcframework.sh ios iphonesimulator
#
# Slices: ios, iphonesimulator (arm64), tvos, appletvsimulator (arm64), macos
# (arm64 + x86_64). Needs Xcode, CMake, Ninja, Conan 2 (the .ttbuild-env venv) and
# rustup with the Apple targets. Each slice takes about 1-1.5 GB under build/; the
# xcframework lands in build/VPN4TVTrustTunnel.xcframework. JOBS limits the ninja
# jobs (the machine also runs Xcode builds).
set -euo pipefail
cd "$(dirname "$0")"
HERE=$(pwd)
BUILD="${BUILD_DIR:-$HERE/build}"
JOBS="${JOBS:-4}"
BUILD_TYPE="${BUILD_TYPE:-MinSizeRel}"
NAME=VPN4TVTrustTunnel
SLICES=("$@")
[ ${#SLICES[@]} -eq 0 ] && SLICES=(ios iphonesimulator tvos appletvsimulator macos)

# rustup's cargo, which honours rust-toolchain.toml and has the Apple targets; a
# Homebrew cargo ahead of it on PATH has no std for iOS or tvOS.
export PATH="$HOME/.cargo/bin:$PATH"

if [ -f "$HERE/../../../.ttbuild-env/bin/activate" ]; then
  # shellcheck disable=SC1091
  source "$HERE/../../../.ttbuild-env/bin/activate"
fi

build_slice() {  # build_slice <os> <arch>
  local os="$1" arch="$2" dir="$BUILD/$1-$2" system sysroot
  case "$os" in
    ios) system=iOS; sysroot=iphoneos ;;
    iphonesimulator) system=iOS; sysroot=iphonesimulator ;;
    tvos) system=tvOS; sysroot=appletvos ;;
    appletvsimulator) system=tvOS; sysroot=appletvsimulator ;;
    macos) system=Darwin; sysroot=macosx ;;
  esac
  echo "### $os $arch"
  mkdir -p "$dir"
  local extra=()
  [ "$system" != Darwin ] && extra=(-DCMAKE_SYSTEM_NAME="$system")
  cmake -S "$HERE" -B "$dir" -GNinja \
    -DCMAKE_BUILD_TYPE="$BUILD_TYPE" \
    -DCMAKE_CXX_FLAGS="-stdlib=libc++" \
    -DTARGET_OS="$os" -DCMAKE_OSX_ARCHITECTURES="$arch" -DCMAKE_OSX_SYSROOT="$sysroot" \
    ${extra[@]+"${extra[@]}"}
  ninja -C "$dir" -j "$JOBS" "$NAME"
}

FRAMEWORKS=()
for slice in "${SLICES[@]}"; do
  case "$slice" in
    macos)
      build_slice macos arm64
      build_slice macos x86_64
      out="$BUILD/macos-universal/$NAME.framework"
      rm -rf "$out"; mkdir -p "$(dirname "$out")"
      cp -R "$BUILD/macos-arm64/$NAME.framework" "$out"
      lipo -create "$BUILD/macos-arm64/$NAME.framework/Versions/A/$NAME" \
        "$BUILD/macos-x86_64/$NAME.framework/Versions/A/$NAME" -output "$out/Versions/A/$NAME"
      FRAMEWORKS+=(-framework "$out")
      ;;
    *)
      build_slice "$slice" arm64
      # CMake's description of a framework names neither the platform nor the
      # oldest system, and App Store Connect refuses such a package.
      plist="$BUILD/$slice-arm64/$NAME.framework/Info.plist"
      case "$slice" in
        ios) os=iPhoneOS ;; iphonesimulator) os=iPhoneSimulator ;;
        tvos) os=AppleTVOS ;; appletvsimulator) os=AppleTVSimulator ;;
      esac
      min=$(xcrun vtool -show-build "$BUILD/$slice-arm64/$NAME.framework/$NAME" | awk '$1 == "minos" {print $2; exit}')
      plutil -replace MinimumOSVersion -string "$min" "$plist"
      plutil -replace CFBundleSupportedPlatforms -json "[\"$os\"]" "$plist"
      FRAMEWORKS+=(-framework "$BUILD/$slice-arm64/$NAME.framework")
      ;;
  esac
done

# Nothing but the wrapper class may be exported (see CMakeLists.txt).
for f in "${FRAMEWORKS[@]}"; do
  [ "$f" = -framework ] && continue
  bin="$f/$NAME"; [ -f "$f/Versions/A/$NAME" ] && bin="$f/Versions/A/$NAME"
  extra=$(nm -gU "$bin" | awk '{print $3}' | grep -v -E '^_OBJC_(META)?CLASS_\$_VTTrustTunnelClient$' || true)
  if [ -n "$extra" ]; then
    echo "ERROR: $bin exports more than VTTrustTunnelClient:" >&2
    echo "$extra" | head -20 >&2
    exit 1
  fi
done

rm -rf "$BUILD/$NAME.xcframework"
xcodebuild -create-xcframework "${FRAMEWORKS[@]}" -output "$BUILD/$NAME.xcframework"
echo "### $BUILD/$NAME.xcframework"
