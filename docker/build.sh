#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 tests/check_upstream.py
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?missing Android SDK}}"
ndk="$sdk/ndk/27.2.12479018"
tools="$sdk/cmake/3.22.1/bin"
out="$PWD/build"
jobs="${JOBS:-4}"
cpp="$PWD/app/src/main/cpp"

# One verified archive cache for the independent CMake and AGP builds.
cache="$out/archives"
mkdir -p "$cache"
fetch() {
    local file="$cache/${1##*/}"
    if ! echo "$2  $file" | sha256sum -c --status; then
        curl -fL --retry 3 "$1" -o "$file.part"
        echo "$2  $file.part" | sha256sum -c -
        mv "$file.part" "$file"
    fi
}
fetch https://github.com/wolfSSL/wolfssl/archive/refs/tags/v5.9.4-stable.tar.gz \
    7256bfc89b183a75183806c7debfa203443873b0b4a562e1b80d68e01b45ac57
fetch https://github.com/ngtcp2/ngtcp2/releases/download/v1.25.0/ngtcp2-1.25.0.tar.xz \
    2a34d2484ba17847a5d11965704e9dd0fac4c6d8efc75ffe1ec7de66d8c6b6fb
for abi in arm64-v8a x86_64; do
    "$tools/cmake" -S "$cpp" -B "$out/$abi" -G Ninja \
        -DCMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake" \
        -DANDROID_ABI="$abi" -DANDROID_PLATFORM=android-29 -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON \
        -DCMAKE_BUILD_TYPE=Release -DSTEER_ARCHIVES="$cache"
    "$tools/cmake" --build "$out/$abi" --parallel "$jobs" --target steerui
    sha256sum "$out/$abi/libsteerui.so"
done
# VARIANT=release needs the STEERUI_KEYSTORE* variables (see .github/workflows/release.yml).
variant="${VARIANT:-debug}"
task="assemble${variant^}"
${GRADLE:-gradle} --no-daemon --max-workers="$jobs" -PsteerArchives="$cache" \
    -Pandroid.aapt2FromMavenOverride="$sdk/build-tools/36.0.0/aapt2" ":app:$task"
apk="$PWD/app/build/outputs/apk/$variant/app-$variant.apk"
"$sdk/build-tools/36.0.0/apksigner" verify "$apk"
python3 - "$apk" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as apk:
    for abi in ('arm64-v8a', 'x86_64'):
        name = f'lib/{abi}/libsteerui.so'
        assert apk.getinfo(name).file_size > 0, name
        print(name, 'OK')
PY
sha256sum "$apk"
