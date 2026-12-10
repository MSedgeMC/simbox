# simbox

**Open-source Linux-native Virtual iPhone & macOS 27 Simulator Engine** supporting **Intel, AMD, NVIDIA, and headless CPU (lavapipe)** Linux hosts with two complementary backends:

1. **Fast Linux-Native Multi-Platform Apple 27.2 Simulator (`simbox native`, powered by [`x86sim`](https://github.com/x86sim/x86sim))**
   - Runs Apple's unmodified ARM64 **iOS 27.2, iPadOS 27.2, watchOS 27.2, tvOS 27.2, and visionOS 27.2** Simulators — including **`iPhone 18 Pro`**, **`iPhone 18 Pro Max`**, dual-display foldable **`iPhone Duo`** (`V68.usdz` 3D hinge + cover/inner displays), **`iPad Pro 13-inch (M5)`**, **`Apple Watch Ultra 4 (49mm)`** (with iPhone pairing, Digital Crown & hand gestures), **`Apple TV 4K (4th gen)`** (Siri Remote), and **`Apple Vision Pro`** — directly on **x86-64 Linux** with **zero macOS VM** (**10–30s** warm boot and **1.4–2.8 GiB** RAM for iPhone 18 Pro/Max, iPad Pro, Watch Ultra 4, and Apple TV 4K; **42.29s** warm pre-AOT / **4.89 GiB** RAM for dual-display iPhone Duo; hardware Metal-over-Vulkan).
   - **Multi-GPU Vulkan support out of the box:**
     - **NVIDIA** (proprietary / NVK): zero-copy `VK_EXT_external_memory_host` (no `/dev/udmabuf` required).
     - **AMD** (`RADV` / Mesa): zero-copy `VK_EXT_external_memory_dma_buf` via `/dev/udmabuf` (with automatic copy fallback if unavailable).
     - **Intel** (`ANV` / Mesa — Iris Xe, Arc, UHD): Vulkan Metal acceleration.
     - **Headless / CI / No GPU**: bundled `lavapipe` software Vulkan (`--gpu cpu`).
   - **Multi-distro & container resilient:** rootless user-namespace Darling (zero `sudo`, plus 66 ms warm Linux-native macOS CLI userland), container `nonroot` fallback, and automatic `APPIMAGE_EXTRACT_AND_RUN=1` when `/dev/fuse` is absent.
   - **ARM64 Linux (`aarch64`) hosts:** `simbox doctor` and `simbox engine install --backend x86sim` detect ARM64 hosts cleanly and guide you to the native KVM `macos27-arm64` profile below.

2. **Full macOS VM Backend (`simbox vm`, `simbox iphone`, powered by [`reims-vgpu`](https://github.com/steelbrain/reims-vgpu) + QEMU/KVM + Ambrosia)**
   - `macos26-x64`: Native AMD-V/Intel VT-x KVM x86-64 macOS 26 (Tahoe) + Vulkan Metal GPU + OpenCore (**16.2s** cold boot to SSH, **46.9 ms** QMP standby at **0.0% CPU**, **316 ms** median instant wake to live SSH, 60 fps Metal, Xcode 26).
   - `macos27-arm64`: Genuine ARM64 macOS 27 (Golden Gate) via `reims-vgpu` + Ambrosia `vmapple` + hardware Vulkan Metal GPU (native KVM on ARM64 Linux; 4-vCPU MTTCG + 2 GiB TB cache + QMP instant standby/wake on x86-64 Linux).
   - `macos27-x64-hybrid`: Experimental hybrid driver overlay grafting `ReimsGraphics.kext` + Metal Vulkan bundle onto Darwin 27 x86-64 + OpenCore.
   - **13 built-in modern Mac display presets** (`simbox profiles presets`: `macbook-air-13`, `macbook-pro-14`, `macbook-pro-16`, `mac-mini`, `imac-24`, `mac-studio`, `studio-display`, `pro-display-xdr`, etc.), multi-vendor GPU/KVM tuning (`doctor` + `vm optimize`), QMP `standby-bench`, headless `screendump` & HID automation, live snapshots, btrfs CoW reflink checkpoints, SSH-backed `simctl`, Metro/Expo port forwarding (`8081`, `19000`, `19001`), and T3 Code SSH Device Host config generation.

See [docs/MULTI_PLATFORM_NATIVE_SPEED.md](docs/MULTI_PLATFORM_NATIVE_SPEED.md) for the complete live-verified multi-platform benchmark matrix, hardware portability table, and CLI quick reference.

## Quickstart: Fast Linux-Native Apple 27.2 Simulators (`x86_64` Linux)

```bash
# 1. Install SHA-256-verified managed x86sim engine into SIMBOX_HOME (pin with --tag if desired)
simbox engine install --backend x86sim

# 2. Check native x86sim readiness (Darling userns/setuid, Vulkan GPU, limits)
#    Note: On hosts that block unprivileged user namespaces, follow the x86sim Setup page
#    to install setuid Darling if `simbox native status` reports Darling is missing.
#    (Run `simbox doctor` separately when checking full macOS KVM VM prerequisites.)
simbox native status

# 3. Inspect detected Vulkan GPUs, zero-copy transport, and built-in multi-platform presets
simbox native gpus
simbox native presets

# 4. Extract Apple's SimulatorHID & CoreSimulatorBridge from your own Xcode
#    (supports Xcode.xip, Xcode.app, XcodeSystemResources.pkg, or an existing simbox macOS VM)
simbox native setup-xcode --xip /path/to/Xcode.xip
# OR, if you already run a simbox macOS VM with Xcode installed:
simbox native setup-xcode --from-vm macos27

# 5. Fetch Apple Simulator Runtimes (no Apple ID required; per-platform disk guards)
simbox native runtime fetch 24B8117        # iOS / iPadOS 27.2 (iPhone 18 Pro/Max, iPad Pro M5)
# simbox native runtime fetch 24B91016s    # iPhone Duo (dual-display foldable)
# simbox native runtime fetch 24S118       # watchOS 27.2 (Apple Watch Ultra 4 / Series 12)
# simbox native runtime fetch 24K150       # tvOS 27.2 (Apple TV 4K)

# 6. Create, boot, drive, screenshot, and benchmark (~10–30s warm boot)
simbox native create iphone18max --preset iphone-18-pro-max --gpu auto
simbox native boot iphone18max
simbox native screenshot iphone18max --out /tmp/iphone18max.png
simbox native benchmark iphone18max
```

## Multi-Tier Turbo Engine & Mac-Free Dev Toolchain (`simbox host`, `simbox turbo`, `simbox dev`)

```bash
# Audit & tune Linux host performance across Intel / AMD / NVIDIA / ARM64 (persistent Vulkan shader cache)
simbox host tune --apply

# Instant <300ms wake via zero-CPU device freeze/thaw & warm KSM device pools
simbox turbo freeze iphone18
simbox turbo thaw iphone18
simbox turbo pool up 2 --model "iPhone 18 Pro" --preset lean
simbox turbo pool take --ttl 1800

# Instant reflink saved states, 10-35ms AX snapshots, live H.264 browser view, & pixel diffing
simbox turbo saved save iphone18 logged-in
simbox turbo snapshot iphone18 --compact
simbox turbo serve start --listen 127.0.0.1:8080
simbox turbo compare iphone18 --baseline baseline.png --diff diff.png

# Translator performance presets, Instruments-style CPU profiling, & Mach-O LC_UUID smart installs
simbox turbo translator preset iphone18 performance
simbox turbo app-cache install iphone18 ./MyApp.app --if-changed
simbox turbo profile iphone18 com.example.app --secs 10 --format speedscope --out profile.json

# Complete Mac-free Apple app development on Linux (Swift, xtool, iOS SDK, XCTest, RN/Expo, shipping)
simbox dev status
simbox dev setup all --xip /path/to/Xcode.xip
simbox dev build ./MyApp --device iphone18
simbox dev xctest iphone18 --spm ./MyApp
simbox dev ship ./MyApp --upload
```

## Security, Licensing & Hygiene

- `simbox` invokes external engines (`reims-ctl`, `x86sim`) strictly out-of-process. Managed downloads installed via `simbox engine install` verify SHA-256 checksums (pass `--tag <TAG>` to pin an exact release; omitting `--tag` selects an eligible published release). If you supply an external binary via `SIMBOX_X86SIM_BIN`, `PATH`, or XDG data directories, verify its provenance and checksum yourself.
- Never commit Apple credentials, tokens, macOS disk images, IPSWs, `Xcode.xip`, Apple simulator parts (`SimulatorHID`, `CoreSimulatorBridge`, `V68.usdz`), or third-party client data.
- Keep all downloaded engines, IPSWs, runtimes, and VM disks outside git under `SIMBOX_HOME` / XDG data directories.
