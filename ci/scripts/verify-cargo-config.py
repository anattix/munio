#!/usr/bin/env python3
"""Validate repository Cargo and toolchain configuration against a trusted baseline.

Treats the inspected workspace strictly as untrusted data and loads the expected
baseline exclusively from the explicit `--baseline` path supplied by the caller.
"""

import argparse
import os
import pathlib
import stat
import sys
import tomllib


def require_regular_file(path: pathlib.Path, label: str) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise SystemExit(
            f"cargo-config-precheck: missing or unreadable {label}: {path} ({exc})"
        ) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SystemExit(
            f"cargo-config-precheck: {label} must be a regular non-symlink file: {path}"
        )


def load_toml_file(path: pathlib.Path, label: str) -> dict:
    require_regular_file(path, label)
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise SystemExit(
            f"cargo-config-precheck: failed to parse {label}: {path} ({exc})"
        ) from exc
    if not isinstance(data, dict):
        raise SystemExit(f"cargo-config-precheck: {label} root must be a TOML table")
    return data


def validate_workspace(workspace_arg: str, baseline_arg: str) -> None:
    baseline_path = pathlib.Path(baseline_arg)
    baseline = load_toml_file(baseline_path, "trusted baseline")
    if (
        baseline.get("schema_version") != 1
        or set(baseline.keys()) != {"schema_version", "cargo_config", "rust_toolchain"}
        or not isinstance(baseline["cargo_config"], dict)
        or not isinstance(baseline["rust_toolchain"], dict)
    ):
        raise SystemExit(
            "cargo-config-precheck: trusted baseline schema is invalid"
        )

    workspace_input = pathlib.Path(workspace_arg)
    try:
        ws_lstat = os.lstat(workspace_input)
    except OSError as exc:
        raise SystemExit(
            f"cargo-config-precheck: workspace root missing: {workspace_input} ({exc})"
        ) from exc
    if stat.S_ISLNK(ws_lstat.st_mode) or not stat.S_ISDIR(ws_lstat.st_mode):
        raise SystemExit(
            f"cargo-config-precheck: workspace root must be a non-symlink directory: {workspace_input}"
        )
    root = workspace_input.resolve(strict=True)

    expected_cargo_dir = root / ".cargo"
    expected_config_path = expected_cargo_dir / "config.toml"
    expected_toolchain_path = root / "rust-toolchain.toml"
    expected_baseline_path = root / "ci" / "cargo-baseline.toml"

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = pathlib.Path(dirpath)
        if ".git" in dirnames:
            dirnames.remove(".git")
        for name in list(dirnames):
            candidate = current / name
            if name == ".cargo":
                if candidate.is_symlink() or candidate != expected_cargo_dir:
                    raise SystemExit(
                        f"cargo-config-precheck: unexpected .cargo directory or symlink: {candidate}"
                    )
            elif name == "rust-toolchain":
                raise SystemExit(
                    f"cargo-config-precheck: unexpected legacy rust-toolchain entry: {candidate}"
                )
            elif name == "rust-toolchain.toml":
                raise SystemExit(
                    f"cargo-config-precheck: unexpected rust-toolchain.toml directory or symlink: {candidate}"
                )
        for name in filenames:
            candidate = current / name
            if name == ".cargo":
                raise SystemExit(
                    f"cargo-config-precheck: unexpected .cargo file: {candidate}"
                )
            elif name == "rust-toolchain":
                raise SystemExit(
                    f"cargo-config-precheck: unexpected legacy rust-toolchain file: {candidate}"
                )
            elif name == "rust-toolchain.toml" and candidate != expected_toolchain_path:
                raise SystemExit(
                    f"cargo-config-precheck: unexpected nested rust-toolchain.toml: {candidate}"
                )

    try:
        cargo_dir_stat = os.lstat(expected_cargo_dir)
    except OSError as exc:
        raise SystemExit(
            f"cargo-config-precheck: missing root .cargo directory: {expected_cargo_dir} ({exc})"
        ) from exc
    if stat.S_ISLNK(cargo_dir_stat.st_mode) or not stat.S_ISDIR(cargo_dir_stat.st_mode):
        raise SystemExit(
            f"cargo-config-precheck: invalid root .cargo directory: {expected_cargo_dir}"
        )

    entries = sorted(os.listdir(expected_cargo_dir))
    allowed_entries = {"config.toml", "mutants.toml"}
    if "config.toml" not in entries or any(entry not in allowed_entries for entry in entries):
        raise SystemExit(
            f"cargo-config-precheck: unexpected entries in .cargo directory: {entries!r}"
        )

    for entry in entries:
        require_regular_file(expected_cargo_dir / entry, f".cargo/{entry}")

    parsed_config = load_toml_file(expected_config_path, ".cargo/config.toml")
    if parsed_config != baseline["cargo_config"]:
        raise SystemExit(
            "cargo-config-precheck: .cargo/config.toml deviated from trusted baseline"
        )

    parsed_toolchain = load_toml_file(expected_toolchain_path, "rust-toolchain.toml")
    if parsed_toolchain != baseline["rust_toolchain"]:
        raise SystemExit(
            "cargo-config-precheck: rust-toolchain.toml deviated from trusted baseline"
        )

    candidate_baseline = load_toml_file(expected_baseline_path, "ci/cargo-baseline.toml")
    if candidate_baseline != baseline:
        raise SystemExit(
            "cargo-config-precheck: ci/cargo-baseline.toml deviated from trusted baseline"
        )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Validate repository Cargo and toolchain configuration before invoking Cargo."
    )
    parser.add_argument("--workspace", required=True, help="Candidate workspace root directory")
    parser.add_argument("--baseline", required=True, help="Trusted ci/cargo-baseline.toml path")
    args = parser.parse_args(argv)
    validate_workspace(args.workspace, args.baseline)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
