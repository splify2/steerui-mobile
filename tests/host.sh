#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 tests/check_upstream.py
export JAVA_HOME="${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")}"
out="$PWD/build/host"
cmake -S app/src/main/cpp -B "$out" -DSTEER_HOST_TESTS=ON \
    -DSTEER_ARCHIVES="${1:-$PWD/build/archives}"
cmake --build "$out" --parallel "${JOBS:-4}" --target steerui
export TEST_ROOT="$out/root.pem" TEST_LEAF="$out/peer.pem" TEST_KEY="$out/peer.key"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj /CN=SteerUITest -addext "basicConstraints=critical,CA:TRUE" \
    -keyout "$out/root.key" -out "$TEST_ROOT" 2>"$out/ca.log"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=peer.test \
    -keyout "$TEST_KEY" -out "$out/peer.csr" 2>"$out/leaf.log"
printf '%s\n' 'subjectAltName=DNS:peer.test' 'extendedKeyUsage=serverAuth' > "$out/extensions"
openssl x509 -req -days 1 -in "$out/peer.csr" -CA "$TEST_ROOT" -CAkey "$out/root.key" \
    -set_serial 2 -extfile "$out/extensions" -out "$TEST_LEAF"
javac --release 17 -encoding UTF-8 -d "$out" app/src/main/java/org/splify2/steerui/{Core,ListParser,ProfileStore,DefaultNetwork,TunnelSwitch}.java tests/{Smoke,Lists,XSteer,Idle,Amnezia}.java
timeout 15s java -ea -Xcheck:jni -Djava.library.path="$out" -cp "$out" Lists "$out"
timeout 15s java -ea -Xcheck:jni -Djava.library.path="$out" -cp "$out" Smoke "$out"
timeout 15s java -ea -Xcheck:jni -Djava.library.path="$out" -cp "$out" Smoke "$out" hy2
timeout 15s java -ea -Xcheck:jni -Djava.library.path="$out" -cp "$out" Idle "$out"
timeout 30s java -ea -Xcheck:jni -Djava.library.path="$out" -cp "$out" XSteer "$out"
timeout 30s java -ea -Xcheck:jni -Djava.library.path="$out" -cp "$out" XSteer "$out" stop
timeout 30s java -ea -Xcheck:jni -Djava.library.path="$out" -cp "$out" XSteer "$out" legacy
timeout 30s java -ea -Xcheck:jni -Djava.library.path="$out" -cp "$out" XSteer "$out" legacy-refuse
for mode in awg wireguard refuse; do
    timeout 20s java -ea -Xcheck:jni -Djava.library.path="$out" -cp "$out" Amnezia "$out" "$mode"
done
