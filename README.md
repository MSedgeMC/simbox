# simbox

**Linux-native Virtual iPhone & macOS 27 Simulator Engine** built on [`reims-vgpu`](https://github.com/steelbrain/reims-vgpu) (hardware Vulkan-accelerated Metal virtual GPU), QEMU/KVM + Ambrosia, live VM snapshots, zero-CPU idle auto-pause, and end-to-end iOS Simulator / Expo / T3 Code integration.

## Architecture Overview

1. **Host & Engine Layer (`simbox doctor`, `simbox engine`)**
   - Verifies Linux 7.2+ kernel, `/dev/kvm`, `/dev/udmabuf`, Vulkan GPU (`radv`/NVIDIA/Intel), btrfs reflink storage, and installs/verifies pinned `reims-vgpu` + QEMU (`x86_64` and `aarch64`) + `Ambrosia` firmware with SHA-256 verification.
2. **Multi-Profile macOS & Custom Driver Layer (`profiles/`, `drivers/`)**
   - `macos27-arm64`: Genuine ARM64 macOS 27 (Golden Gate) via `reims-vgpu` + Ambrosia `vmapple` + hardware Vulkan Metal GPU + multi-threaded TCG, supporting native ARM64 Xcode 27 & iOS 27 Simulator.
   - `macos26-x64`: Native AMD-V/Intel VT-x KVM x86-64 macOS 26 (Tahoe) + Vulkan Metal GPU + OpenCore, supporting blazing-fast native KVM Xcode 26 & iOS 26 Simulator AND serving as a macOS builder host.
   - `macos27-x64-hybrid`: Custom driver bridge grafting `reims-vgpu`'s `ReimsGraphics.kext` + Metal Vulkan bundle onto Darwin 27 x86-64 (`hao-patcher` `generic`) + OpenCore.
3. **Efficiency & Instant Resume (`qmp`, `snapshots`, `auto-pause`)**
   - QEMU QMP control for zero-CPU idle pause/resume, headless `screendump` & HID input automation, live snapshots, and btrfs CoW reflink checkpoints.
4. **Virtual iPhone Control Plane (`simbox iphone`)**
   - SSH-backed `xcrun simctl` orchestration, Metro/Expo port forwarding (`8081`, `19000`, `19001`), macOS guest debloat scripts, pure-iPhone cropped viewer, and T3 Code SSH Device Host config generation.

## Security & Hygiene

- Never commit Apple credentials, tokens, macOS disk images, IPSWs, or any third-party client data.
- Keep all downloaded engines, IPSWs, and VM disks strictly inside `~/.local/share/simbox` (or `SIMBOX_HOME`), outside git.
