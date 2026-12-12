# Kotlin Multiplatform (KMP) & Compose Multiplatform (CMP) on simbox

**Status: not supported as a Linux-native build. Running a prebuilt iOS
Simulator `.app` is possible.**

This page answers the common KMP/CMP question: can simbox build and run the
iOS side of a Kotlin Multiplatform or Compose Multiplatform app on Linux?

## Short answer

No, not the build. simbox can **install and launch** an already-built iOS
Simulator `.app` on its Linux-native simulators, but it cannot link the
Kotlin/Native iOS framework on Linux.

Kotlin/Native only supports Apple targets on **macOS hosts with Xcode**. That
is an upstream Kotlin limitation
([host support matrix](https://kotlinlang.org/docs/native-target-support.html#hosts)),
not something the slim Xcode SDK or `xtool` changes. A Gradle task such as
`linkDebugFrameworkIosSimulatorArm64` therefore fails on a Linux host even
with simbox installed.

The practical workflow is:

1. Build the **complete** iOS Simulator `.app` (Gradle + Xcode) on macOS,
   either on a real Mac or inside a simbox macOS VM.
2. Copy the `.app` to the Linux host.
3. Install and launch it on a simbox native simulator.

Step 3 is supported today. Steps 1-2 are a manual workflow, not a `simbox`
command.

## What simbox supports today

| Piece | Status |
| --- | --- |
| Build KMP/CMP iOS framework or `.app` on Linux | Not supported (Kotlin/Native requires a macOS host) |
| Run a prebuilt iOS Simulator `.app` | Supported via `simbox native install` / `simbox native launch` |
| Swift/SwiftUI, XCTest, React Native, Flutter | Supported via `simbox dev` (see README) |
| Gradle integration in `simbox dev` | Not implemented |

`simbox dev` is built around the Swift toolchain and `xtool`. There is no
Gradle, Kotlin, or Compose integration in the CLI. `simbox dev convert` can
turn an `.xcodeproj` into an xtool package, but a KMP iOS app's Xcode project
runs Gradle in a build phase to embed the Kotlin framework, so conversion
does not remove the need for a macOS/Xcode build.

## Option A: build on a Mac, run on Linux

On macOS with Xcode installed, from the project root:

```sh
# Optional: link the framework alone (needs macOS + Xcode)
./gradlew :composeApp:linkDebugFrameworkIosSimulatorArm64

# Build the complete simulator app (KMP wizard projects ship an iosApp project)
xcodebuild \
  -project iosApp/iosApp.xcodeproj \
  -scheme iosApp \
  -configuration Debug \
  -sdk iphonesimulator \
  -derivedDataPath build/ios
```

The resulting app is under
`build/ios/Build/Products/Debug-iphonesimulator/iosApp.app`.

Copy it to the Linux machine, then:

```sh
# Create and boot a simulator if you do not have one yet
simbox native create iphone18 --preset iphone-18-pro --gpu auto
simbox native boot iphone18

# Install and launch
simbox native install iphone18 /path/to/iosApp.app
simbox native launch iphone18 com.example.myapp
```

Use the bundle identifier from your `Info.plist` / Gradle config for the
launch step.

## Option B: build in a simbox macOS VM, run on the native simulator

This keeps everything on one Linux machine, but the build runs inside a
macOS guest:

```sh
simbox vm create macos26 --profile macos26-x64 --resolution macbook-pro-14
simbox vm start macos26
simbox vm wake macos26 --wait-ssh
```

Find the forwarded SSH port for the VM (`vm.toml` / `simbox vm list --json`;
the built-in profiles default to 2223 for `macos26-x64` and 2222 for
`macos27-arm64`), then copy the project into the guest and build there:

```sh
scp -P 2223 -r /path/to/MyKmpApp simbox@127.0.0.1:~/
ssh -p 2223 simbox@127.0.0.1
# inside the VM: install Xcode + a JDK, then
# ./gradlew ... && xcodebuild ... -sdk iphonesimulator
```

Copy the built `.app` back:

```sh
scp -P 2223 simbox@127.0.0.1:~/MyKmpApp/build/ios/Build/Products/Debug-iphonesimulator/iosApp.app .
simbox native install iphone18 iosApp.app
simbox native launch iphone18 com.example.myapp
```

The x86_64 macOS profile (`macos26-x64`) is the faster option on an x86_64
Linux host. Use an Xcode version that supports the simulator runtime you
installed with `simbox native runtime fetch`.

## Requirements and caveats

- The `.app` must be built for the **iOS Simulator SDK**, not for a device.
  It must contain an **arm64 simulator slice**; the zero-VM simulator runs
  Apple's unmodified ARM64 iOS runtime.
- The Kotlin framework must be embedded in the app (the standard
  `embedAndSignAppleFrameworkForXcode` phase does this). An `.app` that only
  contains a linked framework is not installable.
- Compose Multiplatform renders through Skia/Metal. simbox provides
  Metal-over-Vulkan, but a Compose UI on a simbox simulator has **not** been
  verified end to end. Treat it as an experiment and check rendering,
  gestures, and input.
- Signing for the Simulator is ad-hoc; no developer account is required.
  Real-device deployment is a different path (`simbox dev deploy`).
- This workflow is not covered by CI. If you try it, a minimal sample
  project plus the Kotlin, Compose, Xcode, and simbox versions would make a
  useful report on the issue.

## What real support would take

A dedicated integration (for example `simbox dev kotlin`) would need to:

1. Run the Gradle/Xcode build where a macOS host is available -- either a
   simbox macOS VM or a remote Mac -- and surface build logs.
2. Fetch the resulting simulator `.app` back to the Linux host.
3. Install and launch it on a native simulator, then report the bundle ID
   and crash logs if it fails.
4. Ship a minimal KMP/CMP fixture to verify framework embedding, arm64
   simulator slices, and Compose rendering.

Until then, KMP/CMP is a documented manual workflow rather than a supported
build target.
