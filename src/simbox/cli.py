from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from typing import Any

from simbox import __version__
from simbox.doctor import format_doctor_report, run_doctor
from simbox.engine import (
    EngineStatus,
    LibCheckResult,
    check_engine_libs,
    get_engine_status,
    install_engine_from_source,
    install_prebuilt_engine,
)
from simbox.errors import SimboxError
from simbox.paths import SimboxPaths
from simbox.profiles import VmProfile, get_profile, list_profiles


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _format_profile_table(profiles: Sequence[VmProfile]) -> str:
    lines = [
        f"{'NAME':<20} {'MACOS':<10} {'ARCH':<8} {'ACCEL':<6} {'RES':<10} {'MIN FREE':<10} STATUS",
        "-" * 82,
    ]
    for profile in profiles:
        status = "experimental" if profile.experimental else "stable"
        lines.append(
            f"{profile.name:<20} {profile.macos_version:<10} {profile.arch.value:<8} "
            f"{profile.accelerator.value:<6} {profile.resolution:<10} "
            f"{profile.min_free_gb:>4} GiB   {status}"
        )
    return "\n".join(lines)


def _format_profile_detail(profile: VmProfile) -> str:
    lines = [
        f"{profile.name} — {profile.title}",
        f"  macOS:         {profile.macos_version} (build {profile.macos_build})",
        f"  iOS SDK:       {profile.ios_sdk_target}",
        f"  Arch / Accel:  {profile.arch.value} / {profile.accelerator.value}",
        f"  vGPU Driver:   {profile.vgpu_driver}",
        f"  Resources:     {profile.cpus} vCPUs, {profile.memory_gb} GiB RAM, "
        f"{profile.disk_gb} GiB disk",
        f"  Display:       {profile.resolution}",
        f"  Min Free Disk: {profile.min_free_gb} GiB",
        f"  SSH Port:      127.0.0.1:{profile.ssh_port}",
        f"  Experimental:  {'yes' if profile.experimental else 'no'}",
        "  Port Forwards:",
    ]
    for fwd in profile.forwards:
        label = f" ({fwd.label})" if fwd.label else ""
        lines.append(f"    - {fwd.to_reims_spec()}{label}")
    if profile.notes:
        lines.append(f"  Notes:         {profile.notes}")
    return "\n".join(lines)


def _format_engine_status(status: EngineStatus) -> str:
    state = "installed" if status.installed else "not installed"
    rows: list[tuple[str, str]] = [
        ("Version", status.version or "-"),
        ("Tag", status.tag or "-"),
        ("Source", status.source or "-"),
        ("Engine Root", str(status.engine_root) if status.engine_root else "-"),
        ("reims-ctl", str(status.reims_ctl) if status.reims_ctl else "not found"),
        ("qemu-x86_64", str(status.qemu_x86_64) if status.qemu_x86_64 else "not found"),
        ("qemu-aarch64", str(status.qemu_aarch64) if status.qemu_aarch64 else "not found"),
    ]
    for tool_name, tool_path in status.tools.items():
        rows.append((tool_name, str(tool_path) if tool_path else "not found"))
    if status.sha256:
        rows.append(("SHA-256", status.sha256))
    if status.installed_at:
        rows.append(("Installed At", status.installed_at))

    width = max(len(label) for label, _ in rows) + 1
    lines = [f"reims-vgpu engine: {state}"]
    for label, value in rows:
        lines.append(f"  {f'{label}:':<{width}} {value}")
    return "\n".join(lines)


def _format_lib_checks(results: Sequence[LibCheckResult]) -> str:
    lines = ["Engine shared library checks (ldd):"]
    for item in results:
        if not item.present:
            lines.append(f"  [MISS] {item.binary_name:<20} not installed")
        elif item.error:
            lines.append(f"  [FAIL] {item.binary_name:<20} {item.error}")
        elif item.missing_libs:
            missing_str = ", ".join(item.missing_libs)
            lines.append(f"  [FAIL] {item.binary_name:<20} missing: {missing_str}")
        else:
            lines.append(f"  [OK]   {item.binary_name:<20} {item.binary_path}")
    if not any(r.binary_name.startswith("qemu-system-") and r.present for r in results):
        lines.append(
            "  [FAIL] qemu-system          no QEMU binary installed (run 'simbox engine install')"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="simbox",
        description="Linux-native Virtual iPhone & macOS 27 Simulator engine.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"simbox {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("version", help="Print simbox version.")

    doctor_parser = subparsers.add_parser("doctor", help="Check Linux host readiness for simbox.")
    doctor_parser.add_argument("--json", action="store_true", help="Output JSON.")
    doctor_parser.add_argument(
        "--profile",
        metavar="NAME",
        default=None,
        help="Validate disk space and resources against a specific VM profile.",
    )

    profiles_parser = subparsers.add_parser("profiles", help="Inspect built-in VM profiles.")
    profiles_sub = profiles_parser.add_subparsers(dest="profiles_cmd", required=True)

    profiles_list = profiles_sub.add_parser("list", help="List available VM profiles.")
    profiles_list.add_argument("--json", action="store_true", help="Output JSON.")

    profiles_show = profiles_sub.add_parser("show", help="Show details of a VM profile.")
    profiles_show.add_argument("name", help="Profile name.")
    profiles_show.add_argument("--json", action="store_true", help="Output JSON.")

    engine_parser = subparsers.add_parser("engine", help="Manage the reims-vgpu engine.")
    engine_sub = engine_parser.add_subparsers(dest="engine_cmd", required=True)

    engine_status = engine_sub.add_parser("status", help="Show installed reims-vgpu engine status.")
    engine_status.add_argument("--json", action="store_true", help="Output JSON.")

    engine_install = engine_sub.add_parser("install", help="Install or update reims-vgpu engine.")
    engine_install.add_argument("--tag", default=None, help="Specific GitHub release tag.")
    engine_install.add_argument(
        "--from-source",
        action="store_true",
        help="Shallow-clone steelbrain/reims-vgpu and run scripts/install-ctl.sh --yes.",
    )
    engine_install.add_argument(
        "--ref",
        default=None,
        help="Git branch/tag/SHA to build when using --from-source (default: master).",
    )
    engine_install.add_argument(
        "--force",
        action="store_true",
        help="Reinstall even if the target release is already present.",
    )
    engine_install.add_argument(
        "--prerelease",
        action="store_true",
        help="Allow pre-release GitHub builds when installing prebuilt engine.",
    )
    engine_install.add_argument("--json", action="store_true", help="Output JSON.")

    engine_libs = engine_sub.add_parser(
        "check-libs",
        help="Run ldd on discovered engine binaries to check shared libraries.",
    )
    engine_libs.add_argument("--json", action="store_true", help="Output JSON.")

    return parser


def _handle_command(args: argparse.Namespace) -> int:
    paths = SimboxPaths()

    if args.command == "version":
        print(f"simbox {__version__}")
        return 0

    if args.command == "doctor":
        report = run_doctor(paths, profile_name=args.profile)
        if args.json:
            _print_json(report.to_dict())
        else:
            print(format_doctor_report(report))
        return 0 if report.ok else 1

    if args.command == "profiles":
        if args.profiles_cmd == "list":
            profiles = list_profiles()
            if args.json:
                _print_json([p.to_dict() for p in profiles])
            else:
                print(_format_profile_table(profiles))
            return 0
        if args.profiles_cmd == "show":
            profile = get_profile(args.name)
            if args.json:
                _print_json(profile.to_dict())
            else:
                print(_format_profile_detail(profile))
            return 0

    if args.command == "engine":
        if args.engine_cmd == "status":
            status = get_engine_status(paths)
            if args.json:
                _print_json(status.to_dict())
            else:
                print(_format_engine_status(status))
            return 0

        if args.engine_cmd == "install":
            if args.from_source:
                conflicts: list[str] = []
                if args.tag is not None:
                    conflicts.append("--tag")
                if args.force:
                    conflicts.append("--force")
                if args.prerelease:
                    conflicts.append("--prerelease")
                if conflicts:
                    raise SimboxError(
                        f"Cannot combine {', '.join(conflicts)} with --from-source",
                        hint=(
                            "Use --ref <BRANCH|TAG|SHA> with --from-source, or omit "
                            "--from-source for prebuilt releases."
                        ),
                    )
                status = install_engine_from_source(
                    paths, ref="master" if args.ref is None else args.ref
                )
            else:
                if args.ref is not None:
                    raise SimboxError(
                        "--ref can only be used with --from-source",
                        hint=(
                            "Pass --from-source --ref <REF>, or use --tag <TAG> "
                            "for a prebuilt release."
                        ),
                    )
                status = install_prebuilt_engine(
                    paths,
                    tag=args.tag,
                    force=args.force,
                    include_prerelease=args.prerelease,
                )
            if args.json:
                _print_json(status.to_dict())
            else:
                print(_format_engine_status(status))
            return 0

        if args.engine_cmd == "check-libs":
            results = check_engine_libs(paths)
            reims_present = any(r.binary_name == "reims-ctl" and r.present for r in results)
            qemu_present = any(
                r.binary_name.startswith("qemu-system-") and r.present for r in results
            )
            all_present_ok = all(r.ok for r in results if r.present)
            overall_ok = reims_present and qemu_present and all_present_ok
            if args.json:
                _print_json(
                    {
                        "ok": overall_ok,
                        "results": [r.to_dict() for r in results],
                    }
                )
            else:
                print(_format_lib_checks(results))
            return 0 if overall_ok else 1

    raise SimboxError(f"Unhandled command: {args.command!r}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    want_json = bool(getattr(args, "json", False))

    try:
        return _handle_command(args)
    except SimboxError as exc:
        if want_json:
            payload: dict[str, Any] = {
                "ok": False,
                "error": exc.message,
                "type": type(exc).__name__,
            }
            if exc.hint:
                payload["hint"] = exc.hint
            _print_json(payload)
        else:
            print(f"error: {exc.message}", file=sys.stderr)
            if exc.hint:
                print(f"hint: {exc.hint}", file=sys.stderr)
        return 1
    except OSError as exc:
        if want_json:
            _print_json(
                {
                    "ok": False,
                    "error": str(exc),
                    "type": type(exc).__name__,
                }
            )
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 1
