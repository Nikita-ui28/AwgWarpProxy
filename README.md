# AWG Warp Proxy

Minimal Android 8.0+ loopback proxy app. The Go engine runs AmneziaWG/WireGuard over the userspace gVisor netstack; it does not create an Android VPN or TUN interface. Local listeners bind only to `127.0.0.1`.

## Features

- SOCKS5 TCP `CONNECT` and `UDP ASSOCIATE` at `127.0.0.1:1080`.
- HTTP `CONNECT` at `127.0.0.1:8080`.
- Import a WireGuard/AWG `.conf` using Android's document picker, paste profile text, or edit and save it in the app.
- Export the active profile to a user-selected `.conf` file.
- The stored profile is encrypted with an AES-GCM key held by Android Keystore.
- YouTube check uses `https://www.youtube.com/generate_204` through the local SOCKS5 listener.
- Go core parses WireGuard peer settings and AWG device settings: `Jc`, `Jmin`, `Jmax`, `S1`-`S4`, `H1`-`H4`, `I1`-`I5`, header protection, content padding, random trailers, cookie handling and timing fields.
- GitHub Actions builds an arm64 debug APK and publishes it as a workflow artifact.

The app does not provision WARP accounts or WARP+ keys and does not implement domain/subnet routing rules or DoH. A WARP profile uses standard WireGuard settings. AWG-only obfuscation parameters are for servers that support the same AWG version; Cloudflare WARP does not become an AWG server by adding client-side obfuscation values. DNS uses the profile's configured DNS server through the userspace tunnel; the outer peer endpoint must be resolved before the tunnel can connect.

The listeners are loopback-only and do not transparently proxy other Android apps. Each client app must be configured to use the SOCKS5/HTTP proxy. The Android manifest intentionally avoids `VpnService` and `BIND_VPN_SERVICE`.

## Build APK

Push to `main` or run **Actions → Build Android APK → Run workflow**. Download `AwgWarpProxy-arm64-debug` from the completed workflow's artifacts.

The workflow builds the Go shared library with Android NDK 27.2 and then runs Gradle. For a local Android Studio build, first build and place the native library:

```sh
cd core
GOOS=android GOARCH=arm64 CGO_ENABLED=1 \
  CC="$ANDROID_HOME/ndk/27.2.12479018/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang" \
  go build -buildmode=c-shared -o ../app/src/main/jniLibs/arm64-v8a/libawgproxy.so .
cd ..
gradle assembleDebug
```

## Configuration notes

Import a normal WireGuard or compatible AWG config containing `[Interface]` and at least one `[Peer]`. The engine accepts IP/CIDR addresses and DNS server IPs, but requires `Address`, `PrivateKey`, peer `PublicKey`, `Endpoint`, and `AllowedIPs`. If no DNS server is specified, `1.1.1.1` is used for name resolution in the userspace tunnel. Endpoint DNS names are resolved by the device's system resolver to establish the outer WireGuard connection.

This project targets SDK 33 to keep the foreground service compatible with the requested minimal permission set. Android 13+ asks for notification permission at first launch. Raising `targetSdk` to 34+ requires declaring the specific foreground-service type permission and reviewing current Android foreground-service policies.

## Repository layout

```text
app/                         Kotlin + Jetpack Compose Android app
  src/main/java/...          UI, service, config import/storage, connectivity check
  src/main/jniLibs/          generated Android Go library (CI output)
core/                        Go native engine and SOCKS/HTTP proxy
  config.go                  WireGuard/AWG config parser and UAPI conversion
  socks.go                   SOCKS5 TCP and UDP handlers
  http.go                    HTTP CONNECT
  jni_android.go/.c          JNI bridge
.github/workflows/build.yml  Android APK CI
```
