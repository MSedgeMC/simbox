# simbox

**Open-source Linux-native Virtual iPhone & macOS 27 Simulator Engine** supporting **Intel, AMD, NVIDIA, and headless CPU (lavapipe)** Linux hosts with two complementary backends:

1. **Fast Linux-Native iOS 27.2+ Simulator (`simbox native`, powered by [`x86sim`](https://github.com/x86sim/x86sim))**
   - Runs Apple's unmodified ARM64 iOS 27.2 Simulator (`iPhone 18 Pro`, `iPhone 18 Pro Max`, `iPad Pro M5`, and dual-display **`iPhone Duo`**) directly on **x86-64 Linux** with **zero macOS VM** (~14s boot, ~1 GiB RAM/device, 60 fps hardware Metal-over-Vulkan).
   - **Multi-GPU Vulkan support out of the box:**
     - **NVIDIA** (proprietary / NVK): zero-copy `VK_EXT_external_memory_host` (no `/dev/udmabuf` required).
     - **AMD** (`RADV` / Mesa): zero-copy `VK_EXT_external_memory_dma_buf` via `/dev/udmabuf` (with automatic copy fallback if unavailable).
     - **Intel** (`ANV` / Mesa — Iris Xe, Arc, UHD): Vulkan Metal acceleration.
     - **Headless / CI / No GPU**: bundled `lavapipe` software Vulkan (`--gpu cpu`).
   - **Multi-distro & container resilient:** rootless user-namespace Darling (zero `sudo`), container `nonroot` fallback, and automatic `APPIMAGE_EXTRACT_AND_RUN=1` when `/dev/fuse` is absent.
   - **ARM64 Linux (`aarch64`) hosts:** `simbox doctor` and `simbox engine install --backend x86sim` detect ARM64 hosts cleanly and guide you to the native KVM `macos27-arm64` profile below.

2. **Full macOS VM Backend (`simbox vm`, `simbox iphone`, powered by [`reims-vgpu`](https://github.com/steelbrain/reims-vgpu) + QEMU/KVM + Ambrosia)**
   - `macos26-x64`: Native AMD-V/Intel VT-x KVM x86-64 macOS 26 (Tahoe) + Vulkan Metal GPU + OpenCore (~18.9s boot, 60 fps, Xcode 26 / iOS 26.5).
   - `macos27-arm64`: Genuine ARM64 macOS 27 (Golden Gate) via `reims-vgpu` + Ambrosia `vmapple` + hardware Vulkan Metal GPU (native KVM on ARM64 Linux; 4-vCPU MTTCG on x86-64 Linux).
   - `macos27-x64-hybrid`: Experimental hybrid driver overlay grafting `ReimsGraphics.kext` + Metal Vulkan bundle onto Darwin 27 x86-64 + OpenCore.
   - QEMU QMP zero-CPU idle pause/resume, headless `screendump` & HID input automation, live snapshots, btrfs CoW reflink checkpoints, SSH-backed `simctl`, Metro/Expo port forwarding (`8081`, `19000`, `19001`), and T3 Code SSH Device Host config generation.

## Quickstart: Fast Linux-Native iOS 27.2 Simulator (`x86_64` Linux)

```bash
# 1. Check host readiness across Intel / AMD / NVIDIA / CPU
simbox doctor

# 2. Install SHA-256-verified x86sim engine into SIMBOX_HOME
simbox engine install --backend x86sim

# 3. Inspect detected Vulkan GPUs and zero-copy transport
simbox native gpus

# 4. Extract Apple's SimulatorHID & CoreSimulatorBridge from your own Xcode
#    (supports Xcode.xip, Xcode.app, XcodeSystemResources.pkg, or an existing simbox macOS VM)
simbox native setup-xcode --xip /path/to/Xcode.xip
# OR, if you already run a simbox macOS VM with Xcode installed:
simbox native setup-xcode --from-vm macos27

# 5. Fetch an Apple iOS 27.2 Simulator Runtime (no Apple ID required)
simbox native runtime list ios
simbox native runtime fetch 24B8117        # iPhone 18 Pro / iPad Pro M5
# simbox native runtime fetch 24B91016s    # iPhone Duo (dual-display foldable)

# 6. Create, boot, screenshot, and benchmark (~14s boot, ~1 GiB RAM)
simbox native create iphone18 --model "iPhone 18 Pro" --gpu auto
simbox native boot iphone18
simbox native screenshot iphone18 --out /tmp/iphone18.png
simbox native benchmark iphone18
```

## Security, Licensing & Hygiene

- `simbox` invokes external engines (`reims-ctl`, `x86sim`) strictly out-of-process over pinned, SHA-256-verified binaries stored under `SIMBOX_HOME` (default `~/.local/share/simbox`).
- Never commit Apple credentials, tokens, macOS disk images, IPSWs, `Xcode.xip`, Apple simulator parts (`SimulatorHID`, `CoreSimulatorBridge`, `V68.usdz`), or third-party client data.
- Keep all downloaded engines, IPSWs, runtimes, and VM disks outside git under `SIMBOX_HOME` / XDG data directories.
