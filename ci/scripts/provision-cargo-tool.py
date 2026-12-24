#!/usr/bin/env python3
"""Verify a cached Cargo tool binary or fall back to authenticated `cargo install --locked`.

Treats any restored cache directory strictly as untrusted input:
1. Rejects symlinks, unexpected directory entries, oversized manifests, or malformed metadata.
2. Verifies exact tool, subcommand, version, toolchain, runner, target, install format,
   and binary SHA-256 digest recorded in `identity.json`.
3. Executes `<binary> <subcommand> --version` and checks the exact `<tool> <version>` prefix.
4. Copies verified binaries atomically into the Cargo bin directory without invoking `chmod(2)`
   (creating POSIX executables with `os.open(..., 0o755)` so sandboxed environments remain safe).
5. On cache miss or any verification failure, clears stale cache/binary state, runs
   `cargo install --locked --force <tool>@<version>`, verifies the freshly installed binary,
   and atomically populates the cache directory for post-job persistence.
"""

import argparse
import hashlib
import json
import os
import pathlib
import re
import secrets
import shutil
import stat
import subprocess
import sys

IDENT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
VALUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_IDENTITY_BYTES = 4096
IDENTITY_FILENAME = "identity.json"
EXPECTED_IDENTITY_KEYS = frozenset(
    {
        "schema_version",
        "install_format",
        "tool",
        "subcommand",
        "version",
        "toolchain",
        "runner",
        "target",
        "binary_name",
        "sha256",
    }
)


def validate_token(value: str, pattern: re.Pattern[str], label: str) -> str:
    if not pattern.match(value):
        raise SystemExit(f"provision-cargo-tool: invalid {label}: {value!r}")
    return value


def binary_filename(tool: str) -> str:
    return f"{tool}.exe" if os.name == "nt" else tool


def default_cache_dir(tool: str) -> pathlib.Path:
    return pathlib.Path.home() / ".munio-tool-cache" / tool


def default_bin_dir() -> pathlib.Path:
    cargo_home = os.environ.get("CARGO_HOME")
    if cargo_home:
        return pathlib.Path(cargo_home) / "bin"
    return pathlib.Path.home() / ".cargo" / "bin"


def lstat_regular_file(path: pathlib.Path) -> os.stat_result | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    return st


def is_executable_regular_file(path: pathlib.Path) -> bool:
    st = lstat_regular_file(path)
    if st is None or st.st_size == 0:
        return False
    if os.name != "nt" and not os.access(path, os.X_OK):
        return False
    return True


def open_regular_for_read(path: pathlib.Path) -> int:
    if lstat_regular_file(path) is None:
        raise OSError(f"not a regular non-symlink file: {path}")
    flags = os.O_RDONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"not a regular file: {path}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    fd = open_regular_for_read(path)
    try:
        with os.fdopen(fd, "rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                digest.update(chunk)
    except BaseException:
        raise
    return digest.hexdigest()


def ensure_non_symlink_dir(path: pathlib.Path) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        path.mkdir(parents=True, exist_ok=True)
        st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise SystemExit(
            f"provision-cargo-tool: target directory must be a non-symlink directory: {path}"
        )


def remove_path_no_follow(path: pathlib.Path) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        path.unlink()
        return
    shutil.rmtree(path)


def copy_file_atomic(
    src: pathlib.Path,
    dst: pathlib.Path,
    *,
    executable: bool,
    expected_sha256: str | None = None,
) -> str:
    ensure_non_symlink_dir(dst.parent)
    try:
        dst_st = os.lstat(dst)
        if stat.S_ISLNK(dst_st.st_mode) or stat.S_ISDIR(dst_st.st_mode):
            remove_path_no_follow(dst)
    except FileNotFoundError:
        pass

    tmp_name = f".{dst.name}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    tmp_path = dst.parent / tmp_name
    out_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        out_flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        out_flags |= os.O_NOFOLLOW
    mode = 0o755 if executable else 0o644

    digest = hashlib.sha256()
    in_fd = open_regular_for_read(src)
    try:
        with os.fdopen(in_fd, "rb") as in_fh:
            out_fd = os.open(tmp_path, out_flags, mode)
            try:
                with os.fdopen(out_fd, "wb") as out_fh:
                    while True:
                        chunk = in_fh.read(65536)
                        if not chunk:
                            break
                        digest.update(chunk)
                        out_fh.write(chunk)
                    out_fh.flush()
                    os.fsync(out_fh.fileno())
            except BaseException:
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
                raise
    except BaseException:
        raise

    actual_sha256 = digest.hexdigest()
    if expected_sha256 is not None and actual_sha256 != expected_sha256:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise RuntimeError(
            f"sha256 changed during copy: expected {expected_sha256}, got {actual_sha256}"
        )

    try:
        os.replace(tmp_path, dst)
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise
    return actual_sha256


def write_json_atomic(dst: pathlib.Path, payload: dict) -> None:
    ensure_non_symlink_dir(dst.parent)
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    tmp_name = f".{dst.name}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    tmp_path = dst.parent / tmp_name
    out_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        out_flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        out_flags |= os.O_NOFOLLOW
    out_fd = os.open(tmp_path, out_flags, 0o644)
    try:
        with os.fdopen(out_fd, "wb") as out_fh:
            out_fh.write(encoded)
            out_fh.flush()
            os.fsync(out_fh.fileno())
        os.replace(tmp_path, dst)
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def verify_binary_version(
    binary_path: pathlib.Path, tool: str, subcommand: str, version: str
) -> tuple[bool, str]:
    if not is_executable_regular_file(binary_path):
        return False, "binary-not-executable-regular-file"
    try:
        proc = subprocess.run(
            [str(binary_path), subcommand, "--version"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"version-exec-failed:{exc}"
    if proc.returncode != 0:
        return False, f"version-exit-{proc.returncode}"
    lines = proc.stdout.splitlines()
    first_line = lines[0].strip() if lines else ""
    tokens = first_line.split()
    if len(tokens) < 2 or tokens[0] != tool or tokens[1] != version:
        return False, f"version-mismatch:{first_line!r}"
    return True, first_line


def verify_cached_entry(
    cache_dir: pathlib.Path,
    *,
    tool: str,
    subcommand: str,
    version: str,
    toolchain: str,
    runner: str,
    target: str,
    install_format: str,
) -> tuple[bool, str, str | None]:
    bin_name = binary_filename(tool)
    try:
        dir_st = os.lstat(cache_dir)
    except FileNotFoundError:
        return False, "cache-miss", None
    except OSError as exc:
        return False, f"cache-stat-error:{exc}", None

    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        return False, "cache-dir-not-regular-directory", None

    try:
        entries = set(os.listdir(cache_dir))
    except OSError as exc:
        return False, f"cache-listdir-error:{exc}", None

    expected_entries = {bin_name, IDENTITY_FILENAME}
    if not entries:
        return False, "cache-miss", None
    if entries != expected_entries:
        return False, f"unexpected-cache-entries:{sorted(entries)}", None

    identity_path = cache_dir / IDENTITY_FILENAME
    identity_st = lstat_regular_file(identity_path)
    if identity_st is None or identity_st.st_size == 0 or identity_st.st_size > MAX_IDENTITY_BYTES:
        return False, "invalid-identity-file", None

    try:
        fd = open_regular_for_read(identity_path)
        with os.fdopen(fd, "rb") as fh:
            raw_identity = fh.read(MAX_IDENTITY_BYTES + 1)
        if len(raw_identity) > MAX_IDENTITY_BYTES:
            return False, "oversized-identity-file", None
        identity = json.loads(raw_identity.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return False, f"invalid-identity-json:{exc}", None

    if not isinstance(identity, dict) or set(identity.keys()) != EXPECTED_IDENTITY_KEYS:
        return False, "invalid-identity-schema", None

    expected_fields = {
        "schema_version": 1,
        "install_format": install_format,
        "tool": tool,
        "subcommand": subcommand,
        "version": version,
        "toolchain": toolchain,
        "runner": runner,
        "target": target,
        "binary_name": bin_name,
    }
    for key, expected_val in expected_fields.items():
        actual_val = identity.get(key)
        if type(actual_val) is not type(expected_val) or actual_val != expected_val:
            return False, f"identity-field-mismatch:{key}", None

    recorded_sha256 = identity.get("sha256")
    if not isinstance(recorded_sha256, str) or not SHA256_RE.match(recorded_sha256):
        return False, "invalid-identity-sha256", None

    cached_bin = cache_dir / bin_name
    if not is_executable_regular_file(cached_bin):
        return False, "cached-binary-invalid", None

    try:
        actual_sha256 = sha256_file(cached_bin)
    except OSError as exc:
        return False, f"cached-binary-read-error:{exc}", None

    if actual_sha256 != recorded_sha256:
        return False, "cached-binary-sha256-mismatch", None

    version_ok, version_detail = verify_binary_version(
        cached_bin, tool, subcommand, version
    )
    if not version_ok:
        return False, f"cached-{version_detail}", None

    return True, version_detail, recorded_sha256


def provision_tool(args: argparse.Namespace) -> int:
    tool = validate_token(args.tool, IDENT_RE, "tool")
    subcommand = validate_token(args.subcommand, IDENT_RE, "subcommand")
    version = validate_token(args.version, VALUE_RE, "version")
    toolchain = validate_token(args.toolchain, VALUE_RE, "toolchain")
    runner = validate_token(args.runner, VALUE_RE, "runner")
    target = validate_token(args.target, VALUE_RE, "target")
    install_format = validate_token(args.install_format, VALUE_RE, "install_format")

    cache_dir = pathlib.Path(args.cache_dir) if args.cache_dir else default_cache_dir(tool)
    bin_dir = pathlib.Path(args.bin_dir) if args.bin_dir else default_bin_dir()
    if os.path.normcase(os.path.abspath(cache_dir)) == os.path.normcase(os.path.abspath(bin_dir)):
        raise SystemExit("provision-cargo-tool: --cache-dir and --bin-dir must be distinct paths")
    bin_name = binary_filename(tool)
    installed_bin = bin_dir / bin_name

    cache_ok, cache_detail, cached_sha256 = verify_cached_entry(
        cache_dir,
        tool=tool,
        subcommand=subcommand,
        version=version,
        toolchain=toolchain,
        runner=runner,
        target=target,
        install_format=install_format,
    )
    if cache_ok and cached_sha256 is not None:
        if args.verify_only:
            print(
                f"provision-cargo-tool: verified cache hit for {tool}@{version} "
                f"(sha256={cached_sha256}, version={cache_detail})"
            )
            return 0
        try:
            copied_sha256 = copy_file_atomic(
                cache_dir / bin_name,
                installed_bin,
                executable=True,
                expected_sha256=cached_sha256,
            )
            installed_ok, installed_detail = verify_binary_version(
                installed_bin, tool, subcommand, version
            )
            if installed_ok and copied_sha256 == cached_sha256:
                print(
                    f"provision-cargo-tool: restored verified {tool}@{version} from cache "
                    f"(sha256={copied_sha256}, version={installed_detail})"
                )
                return 0
            cache_detail = f"restored-{installed_detail}"
        except (OSError, RuntimeError) as exc:
            cache_detail = f"restore-copy-failed:{exc}"

    if args.verify_only:
        print(
            f"provision-cargo-tool: cache verification failed for {tool}@{version} ({cache_detail})",
            file=sys.stderr,
        )
        return 1

    print(
        f"provision-cargo-tool: cache unavailable or rejected for {tool}@{version} "
        f"({cache_detail}); installing via authenticated cargo install --locked",
        file=sys.stderr,
    )
    remove_path_no_follow(cache_dir)
    remove_path_no_follow(installed_bin)
    ensure_non_symlink_dir(bin_dir)

    install_cmd = [args.cargo_bin, "install", "--locked", "--force", f"{tool}@{version}"]
    try:
        proc = subprocess.run(install_cmd, check=False)
    except OSError as exc:
        print(
            f"provision-cargo-tool: failed to launch {args.cargo_bin!r} for {tool}@{version}: {exc}",
            file=sys.stderr,
        )
        return 1
    if proc.returncode != 0:
        print(
            f"provision-cargo-tool: cargo install failed for {tool}@{version} "
            f"(exit {proc.returncode})",
            file=sys.stderr,
        )
        return proc.returncode

    installed_ok, installed_detail = verify_binary_version(
        installed_bin, tool, subcommand, version
    )
    if not installed_ok:
        remove_path_no_follow(installed_bin)
        print(
            f"provision-cargo-tool: freshly installed {tool}@{version} failed verification "
            f"({installed_detail}); refusing to populate cache",
            file=sys.stderr,
        )
        return 1

    installed_sha256 = sha256_file(installed_bin)
    ensure_non_symlink_dir(cache_dir)
    cached_bin = cache_dir / bin_name
    copied_sha256 = copy_file_atomic(
        installed_bin,
        cached_bin,
        executable=True,
        expected_sha256=installed_sha256,
    )
    identity_payload = {
        "schema_version": 1,
        "install_format": install_format,
        "tool": tool,
        "subcommand": subcommand,
        "version": version,
        "toolchain": toolchain,
        "runner": runner,
        "target": target,
        "binary_name": bin_name,
        "sha256": copied_sha256,
    }
    write_json_atomic(cache_dir / IDENTITY_FILENAME, identity_payload)

    post_ok, post_detail, _ = verify_cached_entry(
        cache_dir,
        tool=tool,
        subcommand=subcommand,
        version=version,
        toolchain=toolchain,
        runner=runner,
        target=target,
        install_format=install_format,
    )
    if not post_ok:
        remove_path_no_follow(cache_dir)
        print(
            f"provision-cargo-tool: populated cache failed post-write verification ({post_detail})",
            file=sys.stderr,
        )
        return 1

    print(
        f"provision-cargo-tool: installed and cached verified {tool}@{version} "
        f"(sha256={copied_sha256}, version={post_detail})"
    )
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify cached Cargo tool binary or fall back to cargo install --locked"
    )
    parser.add_argument("--tool", required=True)
    parser.add_argument("--subcommand", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--toolchain", required=True)
    parser.add_argument("--runner", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--install-format", required=True)
    parser.add_argument("--cache-dir")
    parser.add_argument("--bin-dir")
    parser.add_argument("--cargo-bin", default="cargo")
    parser.add_argument("--verify-only", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    return provision_tool(parse_args(sys.argv[1:] if argv is None else argv))


if __name__ == "__main__":
    raise SystemExit(main())
