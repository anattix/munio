#!/usr/bin/env python3
"""Verify a cached Cargo tool binary or provision it from a digest-pinned release archive.

Treats any restored cache directory strictly as untrusted input and anchors provenance in
Git-tracked `ci/tools.lock.toml`:
1. Requires Python >= 3.11 and loads the pinned `url` and digests for `(tool, target)` from
   `ci/tools.lock.toml`.
2. When `GITHUB_EVENT_NAME=schedule`, logs `cold: true` and fails closed if any cache root is
   already populated so scheduled runs always execute cold.
3. Rejects symlinks (except the verified `kani-<version>/toolchain` symlink for `kani-verifier`),
   unexpected cache entries, unsafe POSIX ownership/permissions (group- or world-writable
   files/directories), oversized files, or mismatched `identity.json` fields.
4. Compares cached binary and Kani bundle tree SHA-256 digests directly against
   `ci/tools.lock.toml` (never trusting cached `identity.json` as an authenticity anchor) BEFORE
   executing any byte from the cache or running any toolchain install. Standard tool binaries
   execute `--version` from a private `0o700` staging directory (never executing directly from the
   cache path); for `kani-verifier`, only the generated launcher is staged in the private `0o700`
   directory while the verified driver executes from `KANI_HOME`, and the Kani bundle tree digest
   is re-verified after toolchain provisioning immediately before the first version probe.
5. On cache integrity mismatch (any non-`cache-miss` verification failure), records
   `cache-integrity-mismatch` on stderr and in `$GITHUB_STEP_SUMMARY` before discarding the
   corrupted cache state and re-provisioning cold from the pinned archive.
6. For `kani-verifier`, extracts the SHA-256-pinned release bundle directly (verifying canonical
   `bundle_tree_sha256`), emits deterministic repo-reviewed `cargo-kani` and `kani` launcher
   proxies verified against pinned `cargo_kani_sha256` and `kani_sha256`, and ensures the pinned
   nightly setup toolchain via `rustup` only in an explicit post-authentication provisioning path.
7. Installs verified binaries atomically into `--bin-dir` (or `$CARGO_HOME/bin`, ignoring
   `CARGO_INSTALL_ROOT`) without invoking `chmod(2)` (using `os.open(..., mode)` so sandboxed
   environments remain safe).
"""

from __future__ import annotations

import sys

if sys.version_info < (3, 11):
    raise SystemExit(
        f"provision-cargo-tool: python >= 3.11 is required, found "
        f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    )

import argparse
import hashlib
import io
import json
import os
import pathlib
import re
import secrets
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zipfile

IDENT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
VALUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
INSTALL_FORMAT_V1 = "pinned-release-archive-v1"
KANI_TOOL = "kani-verifier"
MAX_LOCKFILE_BYTES = 256 * 1024
MAX_IDENTITY_BYTES = 4096
MAX_KANI_IDENTITY_BYTES = 2 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_KANI_ARCHIVE_BYTES = 256 * 1024 * 1024
MAX_BINARY_BYTES = 256 * 1024 * 1024
MAX_KANI_TOTAL_FILES = 4096
MAX_COMPONENTS_FILE_BYTES = 64 * 1024
REQUIRED_KANI_SETUP_BASE_COMPONENTS = ("rustc", "cargo", "rust-std")
REQUIRED_KANI_SETUP_COMPONENTS = ("rustc-dev", "rust-src", "llvm-tools", "rustfmt")
RUSTUP_COMPONENT_ALIASES = {
    "llvm-tools-preview": "llvm-tools",
    "rustfmt-preview": "rustfmt",
    "clippy-preview": "clippy",
    "miri-preview": "miri",
    "rls-preview": "rls",
    "rust-analyzer-preview": "rust-analyzer",
}
DOWNLOAD_TIMEOUT_SECONDS = 120
DOWNLOAD_MAX_ATTEMPTS = 3
IDENTITY_FILENAME = "identity.json"
DEFAULT_LOCKFILE_REL = pathlib.Path("ci/tools.lock.toml")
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
        "archive_sha256",
        "binary_sha256",
    }
)
EXPECTED_KANI_IDENTITY_KEYS = frozenset(
    {
        "schema_version",
        "install_format",
        "tool",
        "subcommand",
        "version",
        "toolchain",
        "runner",
        "target",
        "archive_sha256",
        "bundle_tree_sha256",
        "cargo_kani_sha256",
        "kani_sha256",
        "setup_toolchain",
        "setup_toolchain_components",
        "cache_files",
        "kani_files",
    }
)


def validate_token(value: str, pattern: re.Pattern[str], label: str) -> str:
    if not pattern.match(value):
        raise SystemExit(f"provision-cargo-tool: invalid {label}: {value!r}")
    return value


def binary_filename(tool: str, target: str) -> str:
    if "windows" in target or os.name == "nt":
        return f"{tool}.exe"
    return tool


def default_cache_dir(tool: str) -> pathlib.Path:
    return pathlib.Path.home() / ".munio-tool-cache" / tool


def default_bin_dir() -> pathlib.Path:
    cargo_home = os.environ.get("CARGO_HOME")
    if cargo_home:
        return pathlib.Path(cargo_home) / "bin"
    return pathlib.Path.home() / ".cargo" / "bin"


def default_kani_home() -> pathlib.Path:
    kani_home = os.environ.get("KANI_HOME")
    if kani_home:
        return pathlib.Path(kani_home)
    return pathlib.Path.home() / ".kani"


def default_rustup_home() -> pathlib.Path:
    rustup_home = os.environ.get("RUSTUP_HOME")
    if rustup_home:
        return pathlib.Path(rustup_home)
    return pathlib.Path.home() / ".rustup"


def is_cold_schedule_event() -> bool:
    return os.environ.get("GITHUB_EVENT_NAME") == "schedule"


def check_cold_cache_root_empty(path: pathlib.Path, label: str) -> str | None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"{label}-stat-error:{exc}"
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return f"{label}-not-directory"
    try:
        entries = os.listdir(path)
    except OSError as exc:
        return f"{label}-listdir-error:{exc}"
    if entries:
        return f"{label}-populated"
    return None


def report_cache_integrity_mismatch(tool: str, version: str, detail: str) -> None:
    print(
        f"provision-cargo-tool: cache-integrity-mismatch for {tool}@{version} ({detail})",
        file=sys.stderr,
    )
    summary_env = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_env:
        return
    summary_path = pathlib.Path(summary_env)
    line = f"- cache-integrity-mismatch: {tool}@{version} ({detail})\n".encode("utf-8")
    try:
        try:
            st = os.lstat(summary_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                print(
                    f"provision-cargo-tool: refusing to write GITHUB_STEP_SUMMARY non-regular path {summary_path}",
                    file=sys.stderr,
                )
                return
        except FileNotFoundError:
            pass
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(summary_path, flags, 0o644)
        try:
            st_open = os.fstat(fd)
            if not stat.S_ISREG(st_open.st_mode):
                print(
                    f"provision-cargo-tool: refusing to write non-regular GITHUB_STEP_SUMMARY {summary_path}",
                    file=sys.stderr,
                )
                return
            with os.fdopen(fd, "wb") as fh:
                fd = -1
                fh.write(line)
                fh.flush()
        finally:
            if fd >= 0:
                os.close(fd)
    except OSError as exc:
        print(
            f"provision-cargo-tool: failed to append GITHUB_STEP_SUMMARY: {exc}",
            file=sys.stderr,
        )


def hash_regular_file_bounded(
    path: pathlib.Path, max_bytes: int, *, enforce_posix_custody: bool
) -> str:
    fd = open_regular_for_read(path, enforce_posix_custody=enforce_posix_custody)
    digest = hashlib.sha256()
    total = 0
    with os.fdopen(fd, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds maximum allowed size ({max_bytes} bytes): {path}")
            digest.update(chunk)
    return digest.hexdigest()


def paths_overlap_or_equal(left: pathlib.Path, right: pathlib.Path) -> bool:
    left_abs = pathlib.Path(os.path.normcase(os.path.abspath(left)))
    right_abs = pathlib.Path(os.path.normcase(os.path.abspath(right)))
    return left_abs == right_abs or left_abs in right_abs.parents or right_abs in left_abs.parents


def check_posix_file_custody(st: os.stat_result) -> str | None:
    if os.name == "nt":
        return None
    if st.st_uid != os.geteuid():
        return "unsafe-owner"
    if (st.st_mode & 0o022) != 0:
        return "unsafe-permissions"
    return None


def check_posix_ancestor_custody(path: pathlib.Path) -> str | None:
    if os.name == "nt":
        return None
    euid = os.geteuid()
    parent = path.parent
    try:
        resolved_parent = parent.resolve(strict=True)
    except OSError as exc:
        return f"parent-resolve-failed:{exc}"
    for ancestor in (resolved_parent, *resolved_parent.parents):
        try:
            st = os.stat(ancestor)
        except OSError as exc:
            return f"ancestor-stat-failed:{exc}"
        if not stat.S_ISDIR(st.st_mode):
            return "ancestor-not-dir"
        if st.st_uid not in (0, euid):
            return "ancestor-unsafe-owner"
        is_sticky = (st.st_mode & stat.S_ISVTX) != 0
        if not is_sticky and (st.st_mode & stat.S_IWOTH) != 0:
            return "ancestor-world-writable"
        if st.st_uid == euid and not is_sticky and (st.st_mode & 0o022) != 0:
            return "ancestor-unsafe-permissions"
    return None


def lstat_regular_file(path: pathlib.Path) -> os.stat_result | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    return st


def open_regular_for_read(path: pathlib.Path, *, enforce_posix_custody: bool) -> int:
    st_lstat = lstat_regular_file(path)
    if st_lstat is None:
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
        if enforce_posix_custody:
            custody_err = check_posix_file_custody(st)
            if custody_err is not None:
                raise PermissionError(custody_err)
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_regular_file_bounded(
    path: pathlib.Path, max_bytes: int, *, enforce_posix_custody: bool
) -> bytes:
    fd = open_regular_for_read(path, enforce_posix_custody=enforce_posix_custody)
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"file exceeds maximum allowed size ({max_bytes} bytes): {path}")
    return data


def ensure_safe_directory(path: pathlib.Path) -> None:
    if not path.exists():
        # Create missing directories conservatively with mode 0o700 so umask 0002 never
        # leaves newly created cache or bin directories group-writable.
        parts_to_create: list[pathlib.Path] = []
        cur = path
        while not cur.exists():
            parts_to_create.append(cur)
            if cur.parent == cur:
                break
            cur = cur.parent
        for part in reversed(parts_to_create):
            try:
                os.mkdir(part, 0o700)
            except FileExistsError:
                pass
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise SystemExit(f"provision-cargo-tool: unable to stat directory {path}: {exc}")
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise SystemExit(
            f"provision-cargo-tool: target directory must be a non-symlink directory: {path}"
        )
    custody_err = check_posix_file_custody(st)
    if custody_err is not None:
        raise SystemExit(
            f"provision-cargo-tool: unsafe directory custody for {path} ({custody_err})"
        )
    ancestor_err = check_posix_ancestor_custody(path)
    if ancestor_err is not None:
        raise SystemExit(
            f"provision-cargo-tool: unsafe ancestor custody for {path} ({ancestor_err})"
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


def write_bytes_atomic(
    dst: pathlib.Path,
    data: bytes,
    *,
    executable: bool,
    private: bool = False,
) -> None:
    ensure_safe_directory(dst.parent)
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
    if private:
        mode = 0o700 if executable else 0o600
    else:
        mode = 0o755 if executable else 0o644

    out_fd = os.open(tmp_path, out_flags, mode)
    try:
        with os.fdopen(out_fd, "wb") as out_fh:
            out_fh.write(data)
            out_fh.flush()
            os.fsync(out_fh.fileno())
        os.replace(tmp_path, dst)
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def write_json_atomic(dst: pathlib.Path, payload: dict[str, object]) -> None:
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    write_bytes_atomic(dst, encoded, executable=False, private=False)


def normalize_archive_member(member: str) -> str | None:
    if not member or "\\" in member or member.startswith("/"):
        return None
    cleaned = member
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if not cleaned or cleaned.endswith("/"):
        return None
    parts = cleaned.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return None
    return "/".join(parts)


def load_pinned_artifact(
    lockfile_path: pathlib.Path,
    *,
    tool: str,
    version: str,
    toolchain: str,
    target: str,
    install_format: str,
    bin_name: str,
) -> dict[str, str]:
    try:
        raw = read_regular_file_bounded(
            lockfile_path, MAX_LOCKFILE_BYTES, enforce_posix_custody=False
        )
        parsed = tomllib.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SystemExit(
            f"provision-cargo-tool: failed to read lockfile {lockfile_path}: {exc}"
        )

    if not isinstance(parsed, dict) or parsed.get("schema_version") != 1:
        raise SystemExit("provision-cargo-tool: invalid lockfile schema_version")

    tc_table = parsed.get("toolchain")
    if not isinstance(tc_table, dict) or tc_table.get("channel") != toolchain:
        raise SystemExit(
            f"provision-cargo-tool: lockfile toolchain mismatch for expected {toolchain!r}"
        )

    cache_table = parsed.get("tool_cache")
    if (
        not isinstance(cache_table, dict)
        or cache_table.get("install_format") != install_format
        or install_format != INSTALL_FORMAT_V1
    ):
        raise SystemExit(
            f"provision-cargo-tool: unsupported or mismatched install_format {install_format!r}"
        )

    tools_table = parsed.get("tools")
    if not isinstance(tools_table, dict):
        raise SystemExit("provision-cargo-tool: lockfile missing [tools] table")
    tool_entry = tools_table.get(tool)
    if not isinstance(tool_entry, dict):
        raise SystemExit(f"provision-cargo-tool: lockfile missing [tools.{tool}]")
    if tool_entry.get("active") is not True or tool_entry.get("version") != version:
        raise SystemExit(
            f"provision-cargo-tool: lockfile active/version mismatch for {tool}@{version}"
        )

    artifacts = tool_entry.get("artifacts")
    if not isinstance(artifacts, dict) or not isinstance(artifacts.get(target), dict):
        raise SystemExit(
            f"provision-cargo-tool: lockfile missing [tools.{tool}.artifacts.{target}]"
        )
    art = artifacts[target]
    url = art.get("url")
    archive_sha256 = art.get("archive_sha256")
    archive_member = art.get("archive_member")
    binary_sha256 = art.get("binary_sha256")

    if not isinstance(url, str):
        raise SystemExit("provision-cargo-tool: lockfile artifact missing url")
    parsed_url = urllib.parse.urlparse(url)
    if parsed_url.scheme != "https" or not parsed_url.netloc:
        raise SystemExit(f"provision-cargo-tool: artifact url must be https: {url!r}")
    if not isinstance(archive_sha256, str) or not SHA256_RE.match(archive_sha256):
        raise SystemExit("provision-cargo-tool: invalid archive_sha256 in lockfile")
    if not isinstance(binary_sha256, str) or not SHA256_RE.match(binary_sha256):
        raise SystemExit("provision-cargo-tool: invalid binary_sha256 in lockfile")
    if not isinstance(archive_member, str):
        raise SystemExit("provision-cargo-tool: invalid archive_member in lockfile")
    norm_member = normalize_archive_member(archive_member)
    if norm_member is None or norm_member.rsplit("/", 1)[-1] != bin_name:
        raise SystemExit(
            f"provision-cargo-tool: archive_member {archive_member!r} does not match {bin_name!r}"
        )

    return {
        "url": url,
        "archive_sha256": archive_sha256,
        "archive_member": norm_member,
        "binary_sha256": binary_sha256,
    }


def verify_staged_binary_version(
    binary_bytes: bytes,
    *,
    bin_name: str,
    tool: str,
    subcommand: str,
    version: str,
) -> tuple[bool, str]:
    stage_parent = os.environ.get("MUNIO_TEST_TMPDIR") or None
    stage_dir = pathlib.Path(tempfile.mkdtemp(prefix="munio-tool-stage-", dir=stage_parent))
    try:
        staged_bin = stage_dir / bin_name
        write_bytes_atomic(staged_bin, binary_bytes, executable=True, private=True)
        try:
            proc = subprocess.run(
                [str(staged_bin), subcommand, "--version"],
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
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)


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
    bin_name: str,
    expected_archive_sha256: str,
    expected_binary_sha256: str,
) -> tuple[bool, str, bytes | None]:
    try:
        dir_st = os.lstat(cache_dir)
    except FileNotFoundError:
        return False, "cache-miss", None
    except OSError as exc:
        return False, f"cache-stat-error:{exc}", None

    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        return False, "cache-dir-not-regular-directory", None
    dir_custody_err = check_posix_file_custody(dir_st)
    if dir_custody_err is not None:
        return False, f"cache-dir-{dir_custody_err}", None
    ancestor_err = check_posix_ancestor_custody(cache_dir)
    if ancestor_err is not None:
        return False, f"cache-dir-{ancestor_err}", None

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
    try:
        raw_identity = read_regular_file_bounded(
            identity_path, MAX_IDENTITY_BYTES, enforce_posix_custody=True
        )
        if not raw_identity:
            return False, "empty-identity-file", None
        identity = json.loads(raw_identity.decode("utf-8"))
    except PermissionError as exc:
        return False, f"identity-{exc}", None
    except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return False, f"invalid-identity-json:{exc}", None

    if not isinstance(identity, dict) or set(identity.keys()) != EXPECTED_IDENTITY_KEYS:
        return False, "invalid-identity-schema", None

    expected_fields: dict[str, object] = {
        "schema_version": 2,
        "install_format": install_format,
        "tool": tool,
        "subcommand": subcommand,
        "version": version,
        "toolchain": toolchain,
        "runner": runner,
        "target": target,
        "binary_name": bin_name,
        "archive_sha256": expected_archive_sha256,
        "binary_sha256": expected_binary_sha256,
    }
    for key, expected_val in expected_fields.items():
        actual_val = identity.get(key)
        if type(actual_val) is not type(expected_val) or actual_val != expected_val:
            return False, f"identity-field-mismatch:{key}", None

    cached_bin = cache_dir / bin_name
    try:
        binary_bytes = read_regular_file_bounded(
            cached_bin, MAX_BINARY_BYTES, enforce_posix_custody=True
        )
    except PermissionError as exc:
        return False, f"cached-binary-{exc}", None
    except (OSError, ValueError) as exc:
        return False, f"cached-binary-read-error:{exc}", None

    if not binary_bytes:
        return False, "cached-binary-empty", None

    actual_sha256 = hashlib.sha256(binary_bytes).hexdigest()
    if actual_sha256 != expected_binary_sha256:
        return False, "cached-binary-sha256-mismatch", None

    # Only execute after the exact Git-tracked binary_sha256 has matched, and always from an
    # isolated private 0o700 staging copy rather than the cache directory directly.
    version_ok, version_detail = verify_staged_binary_version(
        binary_bytes,
        bin_name=bin_name,
        tool=tool,
        subcommand=subcommand,
        version=version,
    )
    if not version_ok:
        return False, f"cached-{version_detail}", None

    return True, version_detail, binary_bytes


class HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme != "https" or not parsed.netloc:
            raise urllib.error.URLError(
                f"refusing non-https redirect target: {newurl!r}"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_https_archive(url: str, *, max_bytes: int = MAX_ARCHIVE_BYTES) -> bytes:
    opener = urllib.request.build_opener(HttpsOnlyRedirectHandler)
    last_err: Exception | None = None
    for attempt in range(1, DOWNLOAD_MAX_ATTEMPTS + 1):
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "munio-provision-cargo-tool/1"},
            )
            with opener.open(req, timeout=DOWNLOAD_TIMEOUT_SECONDS) as resp:
                final_url = urllib.parse.urlparse(resp.geturl())
                if final_url.scheme != "https" or not final_url.netloc:
                    raise urllib.error.URLError(
                        f"refusing non-https final response url: {resp.geturl()!r}"
                    )
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError(
                            f"archive exceeds maximum allowed size ({max_bytes} bytes)"
                        )
                    chunks.append(chunk)
                return b"".join(chunks)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_err = exc
            if attempt < DOWNLOAD_MAX_ATTEMPTS:
                time.sleep(2 * attempt)
    raise RuntimeError(f"download failed after {DOWNLOAD_MAX_ATTEMPTS} attempts: {last_err}")


def extract_pinned_member(archive_bytes: bytes, url_or_name: str, expected_member: str) -> bytes:
    lower_name = url_or_name.lower()
    if lower_name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as zf:
            matched: zipfile.ZipInfo | None = None
            for info in zf.infolist():
                norm = normalize_archive_member(info.filename)
                if norm != expected_member:
                    continue
                if matched is not None:
                    raise ValueError(f"duplicate zip member {expected_member!r}")
                unix_mode = info.external_attr >> 16
                if unix_mode and stat.S_ISLNK(unix_mode):
                    raise ValueError(f"symlink zip member rejected: {expected_member!r}")
                if info.is_dir():
                    raise ValueError(f"directory zip member rejected: {expected_member!r}")
                if info.file_size <= 0 or info.file_size > MAX_BINARY_BYTES:
                    raise ValueError(
                        f"zip member size out of bounds ({info.file_size} bytes): {expected_member!r}"
                    )
                matched = info
            if matched is None:
                raise ValueError(f"zip archive missing pinned member {expected_member!r}")
            with zf.open(matched, "r") as member_fh:
                data = member_fh.read(MAX_BINARY_BYTES + 1)
            if len(data) > MAX_BINARY_BYTES:
                raise ValueError(f"extracted zip member exceeded {MAX_BINARY_BYTES} bytes")
            return data

    if lower_name.endswith(".tar.gz") or lower_name.endswith(".tgz"):
        tar_mode = "r:gz"
    elif lower_name.endswith(".tar.xz"):
        tar_mode = "r:xz"
    else:
        raise ValueError(f"unsupported archive extension: {url_or_name!r}")

    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode=tar_mode) as tf:
        matched_tar: tarfile.TarInfo | None = None
        for member in tf.getmembers():
            norm = normalize_archive_member(member.name)
            if norm != expected_member:
                continue
            if matched_tar is not None:
                raise ValueError(f"duplicate tar member {expected_member!r}")
            if not member.isreg() or member.issym() or member.islnk():
                raise ValueError(f"non-regular tar member rejected: {expected_member!r}")
            if member.size <= 0 or member.size > MAX_BINARY_BYTES:
                raise ValueError(
                    f"tar member size out of bounds ({member.size} bytes): {expected_member!r}"
                )
            matched_tar = member
        if matched_tar is None:
            raise ValueError(f"tar archive missing pinned member {expected_member!r}")
        extracted = tf.extractfile(matched_tar)
        if extracted is None:
            raise ValueError(f"unable to extract tar member {expected_member!r}")
        with extracted:
            data = extracted.read(MAX_BINARY_BYTES + 1)
        if len(data) > MAX_BINARY_BYTES:
            raise ValueError(f"extracted tar member exceeded {MAX_BINARY_BYTES} bytes")
        return data


def load_pinned_kani_artifact(
    lockfile_path: pathlib.Path,
    *,
    tool: str,
    version: str,
    toolchain: str,
    target: str,
    install_format: str,
) -> dict[str, object]:
    try:
        raw = read_regular_file_bounded(
            lockfile_path, MAX_LOCKFILE_BYTES, enforce_posix_custody=False
        )
        parsed = tomllib.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SystemExit(
            f"provision-cargo-tool: failed to read lockfile {lockfile_path}: {exc}"
        )

    if not isinstance(parsed, dict) or parsed.get("schema_version") != 1:
        raise SystemExit("provision-cargo-tool: invalid lockfile schema_version")

    tc_table = parsed.get("toolchain")
    if not isinstance(tc_table, dict) or tc_table.get("channel") != toolchain:
        raise SystemExit(
            f"provision-cargo-tool: lockfile toolchain mismatch for expected {toolchain!r}"
        )

    cache_table = parsed.get("tool_cache")
    if (
        not isinstance(cache_table, dict)
        or cache_table.get("install_format") != install_format
        or install_format != INSTALL_FORMAT_V1
    ):
        raise SystemExit(
            f"provision-cargo-tool: unsupported or mismatched install_format {install_format!r}"
        )

    tools_table = parsed.get("tools")
    if not isinstance(tools_table, dict):
        raise SystemExit("provision-cargo-tool: lockfile missing [tools] table")
    tool_entry = tools_table.get(tool)
    if not isinstance(tool_entry, dict):
        raise SystemExit(f"provision-cargo-tool: lockfile missing [tools.{tool}]")
    if tool_entry.get("active") is not True or tool_entry.get("version") != version:
        raise SystemExit(
            f"provision-cargo-tool: lockfile active/version mismatch for {tool}@{version}"
        )

    artifacts = tool_entry.get("artifacts")
    if not isinstance(artifacts, dict) or not isinstance(artifacts.get(target), dict):
        raise SystemExit(
            f"provision-cargo-tool: lockfile missing [tools.{tool}.artifacts.{target}]"
        )
    art = artifacts[target]
    url = art.get("url")
    archive_sha256 = art.get("archive_sha256")
    bundle_tree_sha256 = art.get("bundle_tree_sha256")
    cargo_kani_sha256 = art.get("cargo_kani_sha256")
    kani_sha256 = art.get("kani_sha256")
    setup_toolchain = art.get("setup_toolchain")
    setup_toolchain_components = art.get("setup_toolchain_components")

    if not isinstance(url, str):
        raise SystemExit("provision-cargo-tool: lockfile artifact missing url")
    parsed_url = urllib.parse.urlparse(url)
    lower_path = parsed_url.path.lower()
    if (
        parsed_url.scheme != "https"
        or not parsed_url.netloc
        or not (lower_path.endswith(".tar.gz") or lower_path.endswith(".tgz"))
    ):
        raise SystemExit(f"provision-cargo-tool: kani artifact url must be https tarball: {url!r}")
    if not isinstance(archive_sha256, str) or not SHA256_RE.match(archive_sha256):
        raise SystemExit("provision-cargo-tool: invalid archive_sha256 in lockfile")
    if not isinstance(bundle_tree_sha256, str) or not SHA256_RE.match(bundle_tree_sha256):
        raise SystemExit("provision-cargo-tool: invalid bundle_tree_sha256 in lockfile")
    if not isinstance(cargo_kani_sha256, str) or not SHA256_RE.match(cargo_kani_sha256):
        raise SystemExit("provision-cargo-tool: invalid cargo_kani_sha256 in lockfile")
    if not isinstance(kani_sha256, str) or not SHA256_RE.match(kani_sha256):
        raise SystemExit("provision-cargo-tool: invalid kani_sha256 in lockfile")
    if not isinstance(setup_toolchain, str) or not VALUE_RE.match(setup_toolchain):
        raise SystemExit("provision-cargo-tool: invalid setup_toolchain in lockfile")
    if (
        not isinstance(setup_toolchain_components, list)
        or not setup_toolchain_components
        or not all(isinstance(c, str) and IDENT_RE.match(c) for c in setup_toolchain_components)
    ):
        raise SystemExit("provision-cargo-tool: invalid setup_toolchain_components in lockfile")
    normalized_pinned = [
        RUSTUP_COMPONENT_ALIASES.get(c, c) for c in setup_toolchain_components
    ]
    if len(set(normalized_pinned)) != len(normalized_pinned):
        raise SystemExit("provision-cargo-tool: duplicate setup_toolchain_components in lockfile")
    missing_required = [
        req for req in REQUIRED_KANI_SETUP_COMPONENTS if req not in normalized_pinned
    ]
    if missing_required:
        raise SystemExit(
            "provision-cargo-tool: lockfile setup_toolchain_components missing required "
            f"components: {', '.join(missing_required)}"
        )

    return {
        "url": url,
        "archive_sha256": archive_sha256,
        "bundle_tree_sha256": bundle_tree_sha256,
        "cargo_kani_sha256": cargo_kani_sha256,
        "kani_sha256": kani_sha256,
        "setup_toolchain": setup_toolchain,
        "setup_toolchain_components": list(setup_toolchain_components),
    }


def compute_bundle_tree_sha256(kani_files: dict[str, str]) -> str:
    """Compute canonical SHA-256 over sorted `rel_path NUL sha256 LF` entries."""
    hasher = hashlib.sha256()
    for rel_path in sorted(kani_files):
        hasher.update(rel_path.encode("utf-8"))
        hasher.update(b"\x00")
        hasher.update(kani_files[rel_path].encode("ascii"))
        hasher.update(b"\n")
    return hasher.hexdigest()


def render_kani_launcher(bin_name: str, version: str) -> bytes:
    """Render a deterministic, repo-reviewed launcher proxy for `cargo-kani` or `kani`."""
    script = f'''#!/usr/bin/env python3
"""Pinned Kani launcher proxy for {bin_name} ({version})."""
from __future__ import annotations

import os
import pathlib
import sys

BIN_NAME = {bin_name!r}
KANI_VERSION = {version!r}


def _unlike_toolchain_lib(entry: str) -> bool:
    parts = pathlib.Path(entry).parts
    return not (len(parts) >= 3 and parts[-1] == "lib" and parts[-3] == "toolchains")


def main() -> int:
    kani_home = os.environ.get("KANI_HOME")
    base_dir = pathlib.Path(kani_home) if kani_home else (pathlib.Path.home() / ".kani")
    kani_dir = base_dir / f"kani-{{KANI_VERSION}}"
    driver = kani_dir / "bin" / "kani-driver"
    if not driver.is_file():
        print(f"{{BIN_NAME}}: missing kani-driver at {{driver}}", file=sys.stderr)
        return 1
    tc_file = kani_dir / "rust-toolchain-version"
    try:
        toolchain = tc_file.read_text(encoding="utf-8").strip()
    except OSError as exc:
        print(f"{{BIN_NAME}}: failed to read {{tc_file}}: {{exc}}", file=sys.stderr)
        return 1
    if not toolchain:
        print(f"{{BIN_NAME}}: empty {{tc_file}}", file=sys.stderr)
        return 1

    env = dict(os.environ)
    pyroot = kani_dir / "pyroot"
    bin_kani = kani_dir / "bin"
    bin_pyroot = pyroot / "bin"

    existing_pypath = env.get("PYTHONPATH")
    env["PYTHONPATH"] = (
        f"{{pyroot}}{{os.pathsep}}{{existing_pypath}}" if existing_pypath else str(pyroot)
    )
    existing_path = env.get("PATH")
    prefix_path = os.pathsep.join((str(bin_kani), str(bin_pyroot)))
    env["PATH"] = f"{{prefix_path}}{{os.pathsep}}{{existing_path}}" if existing_path else prefix_path

    loader_var = "DYLD_FALLBACK_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH"
    loader_val = env.get(loader_var)
    if loader_val is not None:
        filtered = [p for p in loader_val.split(os.pathsep) if p and _unlike_toolchain_lib(p)]
        env[loader_var] = os.pathsep.join(filtered)

    env["RUSTUP_TOOLCHAIN"] = toolchain
    os.execve(str(driver), [BIN_NAME, *sys.argv[1:]], env)


if __name__ == "__main__":
    raise SystemExit(main())
'''
    return script.encode("utf-8")


def extract_pinned_kani_bundle(
    archive_bytes: bytes,
    *,
    version: str,
    kani_root: pathlib.Path,
) -> None:
    """Safely extract a digest-verified Kani release tarball into `kani_root`."""
    expected_root_name = f"kani-{version}"
    expected_prefix = f"{expected_root_name}/"
    ensure_safe_directory(kani_root)

    seen_files: set[str] = set()
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tf:
        for member in tf.getmembers():
            raw_name = member.name.rstrip("/")
            if not raw_name:
                continue
            norm = normalize_archive_member(raw_name)
            if norm == expected_root_name:
                if not member.isdir() or member.issym() or member.islnk():
                    raise ValueError(f"kani archive root must be a directory: {member.name!r}")
                continue
            if not norm.startswith(expected_prefix):
                raise ValueError(
                    f"kani archive member outside {expected_prefix!r}: {member.name!r}"
                )
            rel_posix = norm[len(expected_prefix) :]
            if not rel_posix or rel_posix == "toolchain" or rel_posix.startswith("toolchain/"):
                raise ValueError(f"kani archive member has forbidden path: {member.name!r}")
            if member.issym() or member.islnk():
                raise ValueError(f"kani archive symlink/hardlink rejected: {member.name!r}")

            dst = kani_root / pathlib.PurePosixPath(rel_posix)
            if member.isdir():
                ensure_safe_directory(dst)
                continue
            if not member.isreg():
                raise ValueError(f"kani archive non-regular member rejected: {member.name!r}")
            if rel_posix in seen_files:
                raise ValueError(f"duplicate kani archive member: {rel_posix!r}")
            if len(seen_files) >= MAX_KANI_TOTAL_FILES:
                raise ValueError("kani archive exceeds maximum file count")
            if member.size < 0 or member.size > MAX_BINARY_BYTES:
                raise ValueError(
                    f"kani archive member size out of bounds ({member.size} bytes): {rel_posix!r}"
                )
            extracted = tf.extractfile(member)
            if extracted is None:
                raise ValueError(f"unable to extract kani archive member: {rel_posix!r}")
            with extracted:
                data = extracted.read(MAX_BINARY_BYTES + 1)
            if len(data) > MAX_BINARY_BYTES:
                raise ValueError(f"kani archive member exceeded {MAX_BINARY_BYTES} bytes")
            ensure_safe_directory(dst.parent)
            write_bytes_atomic(
                dst,
                data,
                executable=bool(member.mode & 0o111),
                private=False,
            )
            seen_files.add(rel_posix)

    if not seen_files:
        raise ValueError("kani archive contained no regular files")


def verify_staged_kani_version(
    binary_bytes: bytes,
    *,
    bin_name: str,
    version: str,
    kani_home: pathlib.Path,
    rustup_home: pathlib.Path,
) -> tuple[bool, str]:
    stage_parent = os.environ.get("MUNIO_TEST_TMPDIR") or None
    stage_dir = pathlib.Path(tempfile.mkdtemp(prefix="munio-kani-stage-", dir=stage_parent))
    try:
        staged_bin = stage_dir / bin_name
        write_bytes_atomic(staged_bin, binary_bytes, executable=True, private=True)
        env = dict(os.environ)
        env["KANI_HOME"] = str(kani_home)
        env["RUSTUP_HOME"] = str(rustup_home)
        try:
            proc = subprocess.run(
                [str(staged_bin), "--version"],
                env=env,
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
        expected_prefix = f"Kani Rust Verifier {version}"
        if first_line != expected_prefix and not first_line.startswith(f"{expected_prefix} "):
            return False, f"version-mismatch:{first_line!r}"
        return True, first_line
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)


def verify_kani_toolchain_link(
    link_path: pathlib.Path,
    rustup_home: pathlib.Path,
    setup_toolchain: str,
) -> bool:
    try:
        link_target = os.readlink(link_path)
    except OSError:
        return False
    if not os.path.isabs(link_target):
        return False
    norm_target = os.path.normpath(link_target)
    expected_abs = os.path.normpath(
        os.path.join(os.path.abspath(rustup_home), "toolchains", setup_toolchain)
    )
    if norm_target == expected_abs:
        return True
    if rustup_home.exists():
        expected_real = os.path.normpath(
            os.path.join(os.path.realpath(rustup_home), "toolchains", setup_toolchain)
        )
        if norm_target == expected_real:
            return True
    return False


def scan_and_hash_kani_tree(
    kani_root: pathlib.Path,
    *,
    rustup_home: pathlib.Path,
    setup_toolchain: str,
) -> tuple[bool, str, dict[str, str]]:
    try:
        root_st = os.lstat(kani_root)
    except OSError as exc:
        return False, f"kani-root-stat-error:{exc}", {}
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        return False, "kani-root-not-directory", {}
    root_custody_err = check_posix_file_custody(root_st)
    if root_custody_err is not None:
        return False, f"kani-root-{root_custody_err}", {}

    files: dict[str, str] = {}
    seen_toolchain_symlink = False

    def walk(cur_dir: pathlib.Path, rel_prefix: str) -> str | None:
        nonlocal seen_toolchain_symlink
        try:
            names = sorted(os.listdir(cur_dir))
        except OSError as exc:
            return f"kani-listdir-error:{exc}"
        for name in names:
            rel_posix = f"{rel_prefix}/{name}" if rel_prefix else name
            full_path = cur_dir / name
            try:
                st = os.lstat(full_path)
            except OSError as exc:
                return f"kani-lstat-error:{rel_posix}:{exc}"
            if stat.S_ISLNK(st.st_mode):
                if rel_posix != "toolchain":
                    return f"kani-unexpected-symlink:{rel_posix}"
                if not verify_kani_toolchain_link(full_path, rustup_home, setup_toolchain):
                    return "kani-toolchain-symlink-mismatch"
                seen_toolchain_symlink = True
                continue
            if stat.S_ISDIR(st.st_mode):
                custody_err = check_posix_file_custody(st)
                if custody_err is not None:
                    return f"kani-dir-{custody_err}:{rel_posix}"
                err = walk(full_path, rel_posix)
                if err is not None:
                    return err
                continue
            if stat.S_ISREG(st.st_mode):
                if len(files) >= MAX_KANI_TOTAL_FILES:
                    return "kani-too-many-files"
                try:
                    digest = hash_regular_file_bounded(
                        full_path, MAX_BINARY_BYTES, enforce_posix_custody=True
                    )
                except PermissionError as exc:
                    return f"kani-file-{exc}:{rel_posix}"
                except (OSError, ValueError) as exc:
                    return f"kani-file-read-error:{rel_posix}:{exc}"
                files[rel_posix] = digest
                continue
            return f"kani-non-regular-entry:{rel_posix}"
        return None

    walk_err = walk(kani_root, "")
    if walk_err is not None:
        return False, walk_err, {}
    if not seen_toolchain_symlink:
        return False, "kani-missing-toolchain-symlink", {}
    if "rust-toolchain-version" not in files:
        return False, "kani-missing-toolchain-version", {}
    try:
        tc_raw = read_regular_file_bounded(
            kani_root / "rust-toolchain-version", 256, enforce_posix_custody=True
        )
        actual_tc = tc_raw.decode("utf-8").strip()
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        return False, f"kani-toolchain-version-read-error:{exc}", {}
    if actual_tc != setup_toolchain:
        return False, f"kani-setup-toolchain-mismatch:{actual_tc!r}", {}
    return True, "ok", files


def normalize_rustup_component_name(raw: str, target: str) -> str:
    """Normalize a `lib/rustlib/components` entry by stripping `-<target>` and `-preview` aliases."""
    name = raw.strip()
    target_suffix = f"-{target}"
    if name.endswith(target_suffix):
        name = name[: -len(target_suffix)]
    return RUSTUP_COMPONENT_ALIASES.get(name, name)


def check_kani_setup_toolchain_present(
    rustup_home: pathlib.Path,
    setup_toolchain: str,
    setup_toolchain_components: list[str] | tuple[str, ...],
    *,
    target: str,
) -> tuple[bool, str]:
    """Read-only check that the pinned Kani nightly setup toolchain and components are installed."""
    tc_dir = rustup_home / "toolchains" / setup_toolchain
    try:
        st = os.lstat(tc_dir)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return False, "kani-setup-toolchain-not-directory"
    except FileNotFoundError:
        return False, "kani-setup-toolchain-missing"
    except OSError as exc:
        return False, f"kani-setup-toolchain-stat-error:{exc}"

    for sub in (tc_dir / "lib", tc_dir / "lib" / "rustlib"):
        try:
            sub_st = os.lstat(sub)
        except FileNotFoundError:
            return False, "kani-setup-toolchain-incomplete:missing-components-manifest"
        except OSError as exc:
            return False, f"kani-setup-toolchain-stat-error:{exc}"
        if stat.S_ISLNK(sub_st.st_mode) or not stat.S_ISDIR(sub_st.st_mode):
            return False, "kani-setup-toolchain-invalid-layout"

    components_path = tc_dir / "lib" / "rustlib" / "components"
    try:
        comp_st = os.lstat(components_path)
    except FileNotFoundError:
        return False, "kani-setup-toolchain-incomplete:missing-components-manifest"
    except OSError as exc:
        return False, f"kani-setup-toolchain-components-stat-error:{exc}"
    if stat.S_ISLNK(comp_st.st_mode) or not stat.S_ISREG(comp_st.st_mode):
        return False, "kani-setup-toolchain-invalid-layout"
    try:
        raw_components = read_regular_file_bounded(
            components_path, MAX_COMPONENTS_FILE_BYTES, enforce_posix_custody=False
        )
    except (OSError, ValueError) as exc:
        return False, f"kani-setup-toolchain-components-read-error:{exc}"

    try:
        text = raw_components.decode("utf-8")
    except UnicodeDecodeError as exc:
        return False, f"kani-setup-toolchain-components-read-error:{exc}"

    installed = {
        normalize_rustup_component_name(line, target)
        for line in text.splitlines()
        if line.strip()
    }
    required_ordered: list[str] = list(REQUIRED_KANI_SETUP_BASE_COMPONENTS)
    for comp in setup_toolchain_components:
        norm = RUSTUP_COMPONENT_ALIASES.get(comp, comp)
        if norm not in required_ordered:
            required_ordered.append(norm)
    missing = [comp for comp in required_ordered if comp not in installed]
    if missing:
        return False, f"kani-setup-toolchain-missing-components:{','.join(missing)}"
    return True, "present"


def ensure_kani_setup_toolchain_installed(
    rustup_home: pathlib.Path,
    setup_toolchain: str,
    setup_toolchain_components: list[str] | tuple[str, ...],
    *,
    target: str,
) -> tuple[bool, str]:
    """Explicit post-authentication provisioning step for the pinned Kani nightly toolchain.

    When absent or missing pinned components in `rustup_home`, installs `setup_toolchain` with
    `--profile minimal` and the explicit pinned component list via `rustup` (network-fetched from
    the configured rustup distribution server), then re-verifies all required components. Never
    called during read-only cache verification.
    """
    present, detail = check_kani_setup_toolchain_present(
        rustup_home,
        setup_toolchain,
        setup_toolchain_components,
        target=target,
    )
    if present:
        return True, "present"
    if not (
        detail == "kani-setup-toolchain-missing"
        or detail.startswith("kani-setup-toolchain-incomplete:")
        or detail.startswith("kani-setup-toolchain-missing-components:")
    ):
        return False, detail

    cmd = [
        "rustup",
        "toolchain",
        "install",
        setup_toolchain,
        "--profile",
        "minimal",
    ]
    for comp in setup_toolchain_components:
        cmd.extend(["--component", comp])
    cmd.append("--no-self-update")

    env = dict(os.environ)
    env["RUSTUP_HOME"] = str(rustup_home)
    old_umask = os.umask(0o022) if os.name != "nt" else None
    try:
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"rustup-toolchain-install-failed:{exc}"
    finally:
        if old_umask is not None:
            os.umask(old_umask)
    if proc.returncode != 0:
        return False, f"rustup-toolchain-install-exit-{proc.returncode}"
    post_present, post_detail = check_kani_setup_toolchain_present(
        rustup_home,
        setup_toolchain,
        setup_toolchain_components,
        target=target,
    )
    if not post_present:
        return False, f"kani-setup-toolchain-incomplete-after-install:{post_detail}"
    return True, "installed"


def verify_cached_kani_entry(
    cache_dir: pathlib.Path,
    kani_home: pathlib.Path,
    rustup_home: pathlib.Path,
    *,
    tool: str,
    subcommand: str,
    version: str,
    toolchain: str,
    runner: str,
    target: str,
    install_format: str,
    expected_archive_sha256: str,
    expected_bundle_tree_sha256: str,
    expected_cargo_kani_sha256: str,
    expected_kani_sha256: str,
    expected_setup_toolchain: str,
    expected_setup_toolchain_components: list[str],
    require_toolchain_present: bool,
    run_version_check: bool,
) -> tuple[bool, str, dict[str, bytes] | None]:
    """Side-effect-free verification of cached Kani launchers and bundle against `ci/tools.lock.toml`."""
    cache_state = check_cold_cache_root_empty(cache_dir, "cache-dir")
    kani_state = check_cold_cache_root_empty(kani_home, "kani-home")
    if cache_state is None and kani_state is None:
        return False, "cache-miss", None
    if cache_state is None or kani_state is None:
        return False, "partial-kani-cache-state", None
    if cache_state != "cache-dir-populated":
        return False, cache_state, None
    if kani_state != "kani-home-populated":
        return False, kani_state, None

    try:
        dir_st = os.lstat(cache_dir)
    except OSError as exc:
        return False, f"cache-stat-error:{exc}", None
    dir_custody_err = check_posix_file_custody(dir_st)
    if dir_custody_err is not None:
        return False, f"cache-dir-{dir_custody_err}", None
    ancestor_err = check_posix_ancestor_custody(cache_dir)
    if ancestor_err is not None:
        return False, f"cache-dir-{ancestor_err}", None

    try:
        kh_st = os.lstat(kani_home)
    except OSError as exc:
        return False, f"kani-home-stat-error:{exc}", None
    kh_custody_err = check_posix_file_custody(kh_st)
    if kh_custody_err is not None:
        return False, f"kani-home-{kh_custody_err}", None
    kh_ancestor_err = check_posix_ancestor_custody(kani_home)
    if kh_ancestor_err is not None:
        return False, f"kani-home-{kh_ancestor_err}", None

    try:
        cache_entries = set(os.listdir(cache_dir))
    except OSError as exc:
        return False, f"cache-listdir-error:{exc}", None
    if cache_entries != {"bin", IDENTITY_FILENAME}:
        return False, f"unexpected-cache-entries:{sorted(cache_entries)}", None

    cache_bin_dir = cache_dir / "bin"
    try:
        bin_dir_st = os.lstat(cache_bin_dir)
    except OSError as exc:
        return False, f"cache-bin-stat-error:{exc}", None
    if stat.S_ISLNK(bin_dir_st.st_mode) or not stat.S_ISDIR(bin_dir_st.st_mode):
        return False, "cache-bin-not-directory", None
    bin_dir_custody = check_posix_file_custody(bin_dir_st)
    if bin_dir_custody is not None:
        return False, f"cache-bin-{bin_dir_custody}", None

    cargo_kani_name = binary_filename("cargo-kani", target)
    kani_name = binary_filename("kani", target)
    expected_bin_entries = {cargo_kani_name, kani_name}
    try:
        bin_entries = set(os.listdir(cache_bin_dir))
    except OSError as exc:
        return False, f"cache-bin-listdir-error:{exc}", None
    if bin_entries != expected_bin_entries:
        return False, f"unexpected-cache-bin-entries:{sorted(bin_entries)}", None

    expected_kani_subdir = f"kani-{version}"
    try:
        kh_entries = set(os.listdir(kani_home))
    except OSError as exc:
        return False, f"kani-home-listdir-error:{exc}", None
    if kh_entries != {expected_kani_subdir}:
        return False, f"unexpected-kani-home-entries:{sorted(kh_entries)}", None

    identity_path = cache_dir / IDENTITY_FILENAME
    try:
        raw_identity = read_regular_file_bounded(
            identity_path, MAX_KANI_IDENTITY_BYTES, enforce_posix_custody=True
        )
        if not raw_identity:
            return False, "empty-identity-file", None
        identity = json.loads(raw_identity.decode("utf-8"))
    except PermissionError as exc:
        return False, f"identity-{exc}", None
    except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return False, f"invalid-identity-json:{exc}", None

    if not isinstance(identity, dict) or set(identity.keys()) != EXPECTED_KANI_IDENTITY_KEYS:
        return False, "invalid-identity-schema", None

    expected_fields: dict[str, object] = {
        "schema_version": 2,
        "install_format": install_format,
        "tool": tool,
        "subcommand": subcommand,
        "version": version,
        "toolchain": toolchain,
        "runner": runner,
        "target": target,
        "archive_sha256": expected_archive_sha256,
        "bundle_tree_sha256": expected_bundle_tree_sha256,
        "cargo_kani_sha256": expected_cargo_kani_sha256,
        "kani_sha256": expected_kani_sha256,
        "setup_toolchain": expected_setup_toolchain,
        "setup_toolchain_components": expected_setup_toolchain_components,
    }
    for key, expected_val in expected_fields.items():
        actual_val = identity.get(key)
        if type(actual_val) is not type(expected_val) or actual_val != expected_val:
            return False, f"identity-field-mismatch:{key}", None

    expected_launcher_digests = {
        cargo_kani_name: expected_cargo_kani_sha256,
        kani_name: expected_kani_sha256,
    }
    expected_cache_files = {
        f"bin/{cargo_kani_name}": expected_cargo_kani_sha256,
        f"bin/{kani_name}": expected_kani_sha256,
    }
    cache_files = identity.get("cache_files")
    if (
        not isinstance(cache_files, dict)
        or set(cache_files.keys()) != set(expected_cache_files.keys())
        or not all(isinstance(v, str) and SHA256_RE.match(v) for v in cache_files.values())
    ):
        return False, "invalid-identity-cache-files", None
    if cache_files != expected_cache_files:
        return False, "identity-cache-files-digest-mismatch", None

    kani_files = identity.get("kani_files")
    if (
        not isinstance(kani_files, dict)
        or not kani_files
        or len(kani_files) > MAX_KANI_TOTAL_FILES
        or not all(
            isinstance(k, str)
            and normalize_archive_member(k) == k
            and k != "toolchain"
            and isinstance(v, str)
            and SHA256_RE.match(v)
            for k, v in kani_files.items()
        )
    ):
        return False, "invalid-identity-kani-files", None
    if compute_bundle_tree_sha256(kani_files) != expected_bundle_tree_sha256:
        return False, "identity-bundle-tree-sha256-mismatch", None

    staged_bins: dict[str, bytes] = {}
    for bin_name in (cargo_kani_name, kani_name):
        cached_bin = cache_bin_dir / bin_name
        try:
            data = read_regular_file_bounded(
                cached_bin, MAX_BINARY_BYTES, enforce_posix_custody=True
            )
        except PermissionError as exc:
            return False, f"cached-binary-{exc}:{bin_name}", None
        except (OSError, ValueError) as exc:
            return False, f"cached-binary-read-error:{bin_name}:{exc}", None
        if not data:
            return False, f"cached-binary-empty:{bin_name}", None
        actual_sha = hashlib.sha256(data).hexdigest()
        if actual_sha != expected_launcher_digests[bin_name]:
            return False, f"cached-binary-sha256-mismatch:{bin_name}", None
        staged_bins[bin_name] = data

    tree_ok, tree_detail, actual_kani_files = scan_and_hash_kani_tree(
        kani_home / expected_kani_subdir,
        rustup_home=rustup_home,
        setup_toolchain=expected_setup_toolchain,
    )
    if not tree_ok:
        return False, tree_detail, None
    actual_bundle_tree_sha256 = compute_bundle_tree_sha256(actual_kani_files)
    if actual_bundle_tree_sha256 != expected_bundle_tree_sha256:
        return False, "kani-bundle-tree-sha256-mismatch", None
    if actual_kani_files != kani_files:
        return False, "kani-files-manifest-mismatch", None

    if require_toolchain_present:
        tc_ok, tc_detail = check_kani_setup_toolchain_present(
            rustup_home,
            expected_setup_toolchain,
            expected_setup_toolchain_components,
            target=target,
        )
        if not tc_ok:
            return False, tc_detail, None

    if run_version_check:
        version_ok, version_detail = verify_staged_kani_version(
            staged_bins[cargo_kani_name],
            bin_name=cargo_kani_name,
            version=version,
            kani_home=kani_home,
            rustup_home=rustup_home,
        )
        if not version_ok:
            return False, f"cached-{version_detail}", None
        return True, version_detail, staged_bins

    return True, "authenticated", staged_bins


def verify_kani_bundle_tree_integrity(
    kani_root: pathlib.Path,
    *,
    rustup_home: pathlib.Path,
    setup_toolchain: str,
    expected_bundle_tree_sha256: str,
) -> tuple[bool, str, dict[str, str]]:
    """Scan a Kani bundle tree and verify its canonical digest against the pinned lockfile value."""
    tree_ok, tree_detail, kani_files = scan_and_hash_kani_tree(
        kani_root,
        rustup_home=rustup_home,
        setup_toolchain=setup_toolchain,
    )
    if not tree_ok:
        return False, tree_detail, {}
    actual_bundle_tree_sha256 = compute_bundle_tree_sha256(kani_files)
    if actual_bundle_tree_sha256 != expected_bundle_tree_sha256:
        return (
            False,
            f"bundle-tree-sha256-mismatch:expected={expected_bundle_tree_sha256}:actual={actual_bundle_tree_sha256}",
            {},
        )
    return True, "ok", kani_files


def prepare_kani_home_for_provisioning(
    kani_home: pathlib.Path,
    expected_subdir: str,
) -> str | None:
    """Validate `kani_home` custody and clean only `expected_subdir` without touching siblings."""
    try:
        st = os.lstat(kani_home)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"kani-home-stat-error:{exc}"
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return "kani-home-not-directory"
    custody_err = check_posix_file_custody(st)
    if custody_err is not None:
        return f"kani-home-{custody_err}"
    ancestor_err = check_posix_ancestor_custody(kani_home)
    if ancestor_err is not None:
        return f"kani-home-{ancestor_err}"
    try:
        entries = set(os.listdir(kani_home))
    except OSError as exc:
        return f"kani-home-listdir-error:{exc}"
    unexpected = sorted(e for e in entries if e != expected_subdir)
    if unexpected:
        return f"unexpected-kani-home-entries:{unexpected}"
    if expected_subdir in entries:
        remove_path_no_follow(kani_home / expected_subdir)
    return None


def provision_kani_tool(
    args: argparse.Namespace,
    *,
    tool: str,
    subcommand: str,
    version: str,
    toolchain: str,
    runner: str,
    target: str,
    install_format: str,
    lockfile_path: pathlib.Path,
    cache_dir: pathlib.Path,
    bin_dir: pathlib.Path,
) -> int:
    kani_home = pathlib.Path(args.kani_home) if args.kani_home else default_kani_home()
    rustup_home = pathlib.Path(args.rustup_home) if args.rustup_home else default_rustup_home()
    if (
        paths_overlap_or_equal(cache_dir, bin_dir)
        or paths_overlap_or_equal(cache_dir, kani_home)
        or paths_overlap_or_equal(bin_dir, kani_home)
    ):
        raise SystemExit(
            "provision-cargo-tool: --cache-dir, --bin-dir, and --kani-home must be disjoint paths"
        )

    artifact = load_pinned_kani_artifact(
        lockfile_path,
        tool=tool,
        version=version,
        toolchain=toolchain,
        target=target,
        install_format=install_format,
    )
    expected_archive_sha256 = str(artifact["archive_sha256"])
    expected_bundle_tree_sha256 = str(artifact["bundle_tree_sha256"])
    expected_cargo_kani_sha256 = str(artifact["cargo_kani_sha256"])
    expected_kani_sha256 = str(artifact["kani_sha256"])
    expected_setup_toolchain = str(artifact["setup_toolchain"])
    raw_components = artifact["setup_toolchain_components"]
    assert isinstance(raw_components, list)
    expected_setup_toolchain_components = [str(c) for c in raw_components]
    cargo_kani_name = binary_filename("cargo-kani", target)
    kani_name = binary_filename("kani", target)
    expected_launcher_digests = {
        cargo_kani_name: expected_cargo_kani_sha256,
        kani_name: expected_kani_sha256,
    }
    installed_cargo_kani = bin_dir / cargo_kani_name
    installed_kani = bin_dir / kani_name

    if is_cold_schedule_event():
        print(
            f"provision-cargo-tool: cold: true (GITHUB_EVENT_NAME=schedule) for {tool}@{version}",
            file=sys.stderr,
        )
        cold_cache_err = check_cold_cache_root_empty(cache_dir, "cache-dir")
        if cold_cache_err is not None:
            print(
                f"provision-cargo-tool: cold schedule run found populated cache root ({cold_cache_err})",
                file=sys.stderr,
            )
            return 1
        cold_kani_err = check_cold_cache_root_empty(kani_home, "kani-home")
        if cold_kani_err is not None:
            print(
                f"provision-cargo-tool: cold schedule run found populated kani root ({cold_kani_err})",
                file=sys.stderr,
            )
            return 1

    cache_ok, cache_detail, cached_bins = verify_cached_kani_entry(
        cache_dir,
        kani_home,
        rustup_home,
        tool=tool,
        subcommand=subcommand,
        version=version,
        toolchain=toolchain,
        runner=runner,
        target=target,
        install_format=install_format,
        expected_archive_sha256=expected_archive_sha256,
        expected_bundle_tree_sha256=expected_bundle_tree_sha256,
        expected_cargo_kani_sha256=expected_cargo_kani_sha256,
        expected_kani_sha256=expected_kani_sha256,
        expected_setup_toolchain=expected_setup_toolchain,
        expected_setup_toolchain_components=expected_setup_toolchain_components,
        require_toolchain_present=args.verify_only,
        run_version_check=args.verify_only,
    )
    if cache_ok and cached_bins is not None:
        if args.verify_only:
            print(
                f"provision-cargo-tool: verified cache hit for {tool}@{version} "
                f"(archive_sha256={expected_archive_sha256}, "
                f"bundle_tree_sha256={expected_bundle_tree_sha256}, version={cache_detail})"
            )
            return 0

        # Explicit post-authentication provisioning step: ensure the pinned nightly toolchain is
        # present in rustup_home only after cached launchers and bundle digests passed lockfile
        # authentication above.
        tc_ok, tc_detail = ensure_kani_setup_toolchain_installed(
            rustup_home,
            expected_setup_toolchain,
            expected_setup_toolchain_components,
            target=target,
        )
        if not tc_ok:
            print(
                f"provision-cargo-tool: failed to ensure kani setup toolchain "
                f"{expected_setup_toolchain} after cache authentication ({tc_detail})",
                file=sys.stderr,
            )
            return 1

        # Refresh Kani bundle tree digest after toolchain provisioning, immediately before the
        # first staged launcher version probe, so bundle modifications during rustup execution
        # cannot reach the in-place driver beneath KANI_HOME.
        post_tc_ok, post_tc_detail, _ = verify_kani_bundle_tree_integrity(
            kani_home / f"kani-{version}",
            rustup_home=rustup_home,
            setup_toolchain=expected_setup_toolchain,
            expected_bundle_tree_sha256=expected_bundle_tree_sha256,
        )
        if not post_tc_ok:
            cache_detail = f"post-toolchain-kani-bundle-integrity:{post_tc_detail}"
        else:
            version_ok, version_detail = verify_staged_kani_version(
                cached_bins[cargo_kani_name],
                bin_name=cargo_kani_name,
                version=version,
                kani_home=kani_home,
                rustup_home=rustup_home,
            )
            if version_ok:
                for bin_name, bin_bytes in cached_bins.items():
                    dst = bin_dir / bin_name
                    expected_sha = expected_launcher_digests[bin_name]
                    write_bytes_atomic(dst, bin_bytes, executable=True, private=False)
                    actual_sha = hashlib.sha256(
                        read_regular_file_bounded(dst, MAX_BINARY_BYTES, enforce_posix_custody=True)
                    ).hexdigest()
                    if actual_sha != expected_sha:
                        remove_path_no_follow(dst)
                        raise SystemExit(
                            f"provision-cargo-tool: installed binary digest drifted after write for {bin_name}"
                        )
                print(
                    f"provision-cargo-tool: restored verified {tool}@{version} from cache "
                    f"(archive_sha256={expected_archive_sha256}, "
                    f"bundle_tree_sha256={expected_bundle_tree_sha256}, version={version_detail})"
                )
                return 0
            cache_detail = f"cached-{version_detail}"

    if cache_detail != "cache-miss":
        report_cache_integrity_mismatch(tool, version, cache_detail)

    if args.verify_only:
        print(
            f"provision-cargo-tool: cache verification failed for {tool}@{version} ({cache_detail})",
            file=sys.stderr,
        )
        return 1

    print(
        f"provision-cargo-tool: cache unavailable or rejected for {tool}@{version} "
        f"({cache_detail}); provisioning pinned kani bundle",
        file=sys.stderr,
    )
    kani_subdir = f"kani-{version}"
    kani_root = kani_home / kani_subdir
    kani_prep_err = prepare_kani_home_for_provisioning(kani_home, kani_subdir)
    if kani_prep_err is not None:
        print(
            f"provision-cargo-tool: refusing to modify kani home {kani_home} "
            f"({kani_prep_err}); preserve existing entries and pass an isolated --kani-home",
            file=sys.stderr,
        )
        return 1

    remove_path_no_follow(cache_dir)
    remove_path_no_follow(installed_cargo_kani)
    remove_path_no_follow(installed_kani)
    ensure_safe_directory(bin_dir)

    try:
        if args.archive_path:
            archive_src = pathlib.Path(args.archive_path)
            archive_bytes = read_regular_file_bounded(
                archive_src, MAX_KANI_ARCHIVE_BYTES, enforce_posix_custody=False
            )
        else:
            archive_bytes = download_https_archive(
                str(artifact["url"]), max_bytes=MAX_KANI_ARCHIVE_BYTES
            )
    except (OSError, ValueError, RuntimeError) as exc:
        print(
            f"provision-cargo-tool: failed to acquire kani bundle for {tool}@{version}: {exc}",
            file=sys.stderr,
        )
        return 1

    actual_archive_sha256 = hashlib.sha256(archive_bytes).hexdigest()
    if actual_archive_sha256 != expected_archive_sha256:
        print(
            f"provision-cargo-tool: archive sha256 mismatch for {tool}@{version}: "
            f"expected {expected_archive_sha256}, got {actual_archive_sha256}",
            file=sys.stderr,
        )
        return 1

    cargo_kani_bytes = render_kani_launcher("cargo-kani", version)
    kani_bytes = render_kani_launcher("kani", version)
    actual_cargo_kani_sha256 = hashlib.sha256(cargo_kani_bytes).hexdigest()
    actual_kani_sha256 = hashlib.sha256(kani_bytes).hexdigest()
    if actual_cargo_kani_sha256 != expected_cargo_kani_sha256:
        print(
            f"provision-cargo-tool: cargo-kani launcher sha256 mismatch for {tool}@{version}: "
            f"expected {expected_cargo_kani_sha256}, got {actual_cargo_kani_sha256}",
            file=sys.stderr,
        )
        return 1
    if actual_kani_sha256 != expected_kani_sha256:
        print(
            f"provision-cargo-tool: kani launcher sha256 mismatch for {tool}@{version}: "
            f"expected {expected_kani_sha256}, got {actual_kani_sha256}",
            file=sys.stderr,
        )
        return 1

    try:
        ensure_safe_directory(kani_home)
        extract_pinned_kani_bundle(
            archive_bytes,
            version=version,
            kani_root=kani_root,
        )
        expected_tc_target = os.path.normpath(
            os.path.join(os.path.abspath(rustup_home), "toolchains", expected_setup_toolchain)
        )
        os.symlink(expected_tc_target, kani_root / "toolchain")
    except (OSError, ValueError, tarfile.TarError) as exc:
        remove_path_no_follow(kani_root)
        print(
            f"provision-cargo-tool: failed to extract pinned kani bundle: {exc}",
            file=sys.stderr,
        )
        return 1

    tree_ok, tree_detail, kani_files = verify_kani_bundle_tree_integrity(
        kani_root,
        rustup_home=rustup_home,
        setup_toolchain=expected_setup_toolchain,
        expected_bundle_tree_sha256=expected_bundle_tree_sha256,
    )
    if not tree_ok:
        remove_path_no_follow(kani_root)
        print(
            f"provision-cargo-tool: provisioned kani bundle tree failed verification for {tool}@{version} ({tree_detail})",
            file=sys.stderr,
        )
        return 1

    tc_ok, tc_detail = ensure_kani_setup_toolchain_installed(
        rustup_home,
        expected_setup_toolchain,
        expected_setup_toolchain_components,
        target=target,
    )
    if not tc_ok:
        remove_path_no_follow(kani_root)
        print(
            f"provision-cargo-tool: failed to install kani setup toolchain "
            f"{expected_setup_toolchain} ({tc_detail})",
            file=sys.stderr,
        )
        return 1

    # Refresh Kani bundle tree digest after toolchain provisioning, immediately before the first
    # staged launcher version probe, so changes during rustup execution are rejected as an
    # integrity mismatch before executing the driver in KANI_HOME.
    post_tc_ok, post_tc_detail, kani_files = verify_kani_bundle_tree_integrity(
        kani_root,
        rustup_home=rustup_home,
        setup_toolchain=expected_setup_toolchain,
        expected_bundle_tree_sha256=expected_bundle_tree_sha256,
    )
    if not post_tc_ok:
        report_cache_integrity_mismatch(
            tool, version, f"post-toolchain-kani-bundle-integrity:{post_tc_detail}"
        )
        remove_path_no_follow(kani_root)
        return 1

    version_ok, version_detail = verify_staged_kani_version(
        cargo_kani_bytes,
        bin_name=cargo_kani_name,
        version=version,
        kani_home=kani_home,
        rustup_home=rustup_home,
    )
    if not version_ok:
        print(
            f"provision-cargo-tool: provisioned {tool}@{version} failed --version check "
            f"({version_detail}); refusing to install or cache",
            file=sys.stderr,
        )
        remove_path_no_follow(kani_root)
        return 1

    ensure_safe_directory(cache_dir / "bin")
    write_bytes_atomic(
        cache_dir / "bin" / cargo_kani_name, cargo_kani_bytes, executable=True, private=False
    )
    write_bytes_atomic(cache_dir / "bin" / kani_name, kani_bytes, executable=True, private=False)

    cache_files = {
        f"bin/{cargo_kani_name}": expected_cargo_kani_sha256,
        f"bin/{kani_name}": expected_kani_sha256,
    }
    identity_payload: dict[str, object] = {
        "schema_version": 2,
        "install_format": install_format,
        "tool": tool,
        "subcommand": subcommand,
        "version": version,
        "toolchain": toolchain,
        "runner": runner,
        "target": target,
        "archive_sha256": expected_archive_sha256,
        "bundle_tree_sha256": expected_bundle_tree_sha256,
        "cargo_kani_sha256": expected_cargo_kani_sha256,
        "kani_sha256": expected_kani_sha256,
        "setup_toolchain": expected_setup_toolchain,
        "setup_toolchain_components": expected_setup_toolchain_components,
        "cache_files": cache_files,
        "kani_files": kani_files,
    }
    write_json_atomic(cache_dir / IDENTITY_FILENAME, identity_payload)

    post_ok, post_detail, _ = verify_cached_kani_entry(
        cache_dir,
        kani_home,
        rustup_home,
        tool=tool,
        subcommand=subcommand,
        version=version,
        toolchain=toolchain,
        runner=runner,
        target=target,
        install_format=install_format,
        expected_archive_sha256=expected_archive_sha256,
        expected_bundle_tree_sha256=expected_bundle_tree_sha256,
        expected_cargo_kani_sha256=expected_cargo_kani_sha256,
        expected_kani_sha256=expected_kani_sha256,
        expected_setup_toolchain=expected_setup_toolchain,
        expected_setup_toolchain_components=expected_setup_toolchain_components,
        require_toolchain_present=True,
        run_version_check=True,
    )
    if not post_ok:
        remove_path_no_follow(cache_dir)
        remove_path_no_follow(kani_root)
        print(
            f"provision-cargo-tool: populated kani cache failed post-write verification ({post_detail})",
            file=sys.stderr,
        )
        return 1

    for bin_name, bin_bytes in (
        (cargo_kani_name, cargo_kani_bytes),
        (kani_name, kani_bytes),
    ):
        dst = bin_dir / bin_name
        expected_sha = expected_launcher_digests[bin_name]
        write_bytes_atomic(dst, bin_bytes, executable=True, private=False)
        actual_sha = hashlib.sha256(
            read_regular_file_bounded(dst, MAX_BINARY_BYTES, enforce_posix_custody=True)
        ).hexdigest()
        if actual_sha != expected_sha:
            remove_path_no_follow(dst)
            print(
                f"provision-cargo-tool: installed binary digest drifted after write for {bin_name}",
                file=sys.stderr,
            )
            return 1

    print(
        f"provision-cargo-tool: provisioned and cached verified {tool}@{version} "
        f"(archive_sha256={expected_archive_sha256}, "
        f"bundle_tree_sha256={expected_bundle_tree_sha256}, version={post_detail})"
    )
    return 0


def provision_tool(args: argparse.Namespace) -> int:
    tool = validate_token(args.tool, IDENT_RE, "tool")
    subcommand = validate_token(args.subcommand, IDENT_RE, "subcommand")
    version = validate_token(args.version, VALUE_RE, "version")
    toolchain = validate_token(args.toolchain, VALUE_RE, "toolchain")
    runner = validate_token(args.runner, VALUE_RE, "runner")
    target = validate_token(args.target, VALUE_RE, "target")
    install_format = validate_token(args.install_format, VALUE_RE, "install_format")

    lockfile_path = pathlib.Path(args.lockfile) if args.lockfile else DEFAULT_LOCKFILE_REL
    cache_dir = pathlib.Path(args.cache_dir) if args.cache_dir else default_cache_dir(tool)
    bin_dir = pathlib.Path(args.bin_dir) if args.bin_dir else default_bin_dir()

    if tool == KANI_TOOL:
        return provision_kani_tool(
            args,
            tool=tool,
            subcommand=subcommand,
            version=version,
            toolchain=toolchain,
            runner=runner,
            target=target,
            install_format=install_format,
            lockfile_path=lockfile_path,
            cache_dir=cache_dir,
            bin_dir=bin_dir,
        )

    if paths_overlap_or_equal(cache_dir, bin_dir):
        raise SystemExit("provision-cargo-tool: --cache-dir and --bin-dir must be distinct paths")

    bin_name = binary_filename(tool, target)
    artifact = load_pinned_artifact(
        lockfile_path,
        tool=tool,
        version=version,
        toolchain=toolchain,
        target=target,
        install_format=install_format,
        bin_name=bin_name,
    )
    expected_archive_sha256 = artifact["archive_sha256"]
    expected_binary_sha256 = artifact["binary_sha256"]
    expected_member = artifact["archive_member"]
    installed_bin = bin_dir / bin_name

    if is_cold_schedule_event():
        print(
            f"provision-cargo-tool: cold: true (GITHUB_EVENT_NAME=schedule) for {tool}@{version}",
            file=sys.stderr,
        )
        cold_cache_err = check_cold_cache_root_empty(cache_dir, "cache-dir")
        if cold_cache_err is not None:
            print(
                f"provision-cargo-tool: cold schedule run found populated cache root ({cold_cache_err})",
                file=sys.stderr,
            )
            return 1

    cache_ok, cache_detail, cached_bytes = verify_cached_entry(
        cache_dir,
        tool=tool,
        subcommand=subcommand,
        version=version,
        toolchain=toolchain,
        runner=runner,
        target=target,
        install_format=install_format,
        bin_name=bin_name,
        expected_archive_sha256=expected_archive_sha256,
        expected_binary_sha256=expected_binary_sha256,
    )
    if cache_ok and cached_bytes is not None:
        if args.verify_only:
            print(
                f"provision-cargo-tool: verified cache hit for {tool}@{version} "
                f"(binary_sha256={expected_binary_sha256}, version={cache_detail})"
            )
            return 0
        write_bytes_atomic(installed_bin, cached_bytes, executable=True, private=False)
        installed_sha256 = hashlib.sha256(
            read_regular_file_bounded(installed_bin, MAX_BINARY_BYTES, enforce_posix_custody=True)
        ).hexdigest()
        if installed_sha256 != expected_binary_sha256:
            remove_path_no_follow(installed_bin)
            raise SystemExit(
                f"provision-cargo-tool: installed binary digest drifted after write for {tool}@{version}"
            )
        print(
            f"provision-cargo-tool: restored verified {tool}@{version} from cache "
            f"(binary_sha256={expected_binary_sha256}, version={cache_detail})"
        )
        return 0

    if cache_detail != "cache-miss":
        report_cache_integrity_mismatch(tool, version, cache_detail)

    if args.verify_only:
        print(
            f"provision-cargo-tool: cache verification failed for {tool}@{version} ({cache_detail})",
            file=sys.stderr,
        )
        return 1

    print(
        f"provision-cargo-tool: cache unavailable or rejected for {tool}@{version} "
        f"({cache_detail}); provisioning pinned release archive",
        file=sys.stderr,
    )
    remove_path_no_follow(cache_dir)
    remove_path_no_follow(installed_bin)
    ensure_safe_directory(bin_dir)

    try:
        if args.archive_path:
            archive_src = pathlib.Path(args.archive_path)
            archive_bytes = read_regular_file_bounded(
                archive_src, MAX_ARCHIVE_BYTES, enforce_posix_custody=False
            )
            archive_label = archive_src.name
        else:
            archive_bytes = download_https_archive(artifact["url"])
            archive_label = artifact["url"]
    except (OSError, ValueError, RuntimeError) as exc:
        print(
            f"provision-cargo-tool: failed to acquire release archive for {tool}@{version}: {exc}",
            file=sys.stderr,
        )
        return 1

    actual_archive_sha256 = hashlib.sha256(archive_bytes).hexdigest()
    if actual_archive_sha256 != expected_archive_sha256:
        print(
            f"provision-cargo-tool: archive sha256 mismatch for {tool}@{version}: "
            f"expected {expected_archive_sha256}, got {actual_archive_sha256}",
            file=sys.stderr,
        )
        return 1

    try:
        binary_bytes = extract_pinned_member(archive_bytes, archive_label, expected_member)
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as exc:
        print(
            f"provision-cargo-tool: failed to extract pinned member {expected_member!r} "
            f"for {tool}@{version}: {exc}",
            file=sys.stderr,
        )
        return 1

    actual_binary_sha256 = hashlib.sha256(binary_bytes).hexdigest()
    if actual_binary_sha256 != expected_binary_sha256:
        print(
            f"provision-cargo-tool: extracted binary sha256 mismatch for {tool}@{version}: "
            f"expected {expected_binary_sha256}, got {actual_binary_sha256}",
            file=sys.stderr,
        )
        return 1

    version_ok, version_detail = verify_staged_binary_version(
        binary_bytes,
        bin_name=bin_name,
        tool=tool,
        subcommand=subcommand,
        version=version,
    )
    if not version_ok:
        print(
            f"provision-cargo-tool: verified binary for {tool}@{version} failed --version check "
            f"({version_detail}); refusing to install or cache",
            file=sys.stderr,
        )
        return 1

    ensure_safe_directory(cache_dir)
    write_bytes_atomic(cache_dir / bin_name, binary_bytes, executable=True, private=False)
    identity_payload: dict[str, object] = {
        "schema_version": 2,
        "install_format": install_format,
        "tool": tool,
        "subcommand": subcommand,
        "version": version,
        "toolchain": toolchain,
        "runner": runner,
        "target": target,
        "binary_name": bin_name,
        "archive_sha256": expected_archive_sha256,
        "binary_sha256": expected_binary_sha256,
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
        bin_name=bin_name,
        expected_archive_sha256=expected_archive_sha256,
        expected_binary_sha256=expected_binary_sha256,
    )
    if not post_ok:
        remove_path_no_follow(cache_dir)
        print(
            f"provision-cargo-tool: populated cache failed post-write verification ({post_detail})",
            file=sys.stderr,
        )
        return 1

    write_bytes_atomic(installed_bin, binary_bytes, executable=True, private=False)
    installed_sha256 = hashlib.sha256(
        read_regular_file_bounded(installed_bin, MAX_BINARY_BYTES, enforce_posix_custody=True)
    ).hexdigest()
    if installed_sha256 != expected_binary_sha256:
        remove_path_no_follow(installed_bin)
        print(
            f"provision-cargo-tool: installed binary digest drifted after write for {tool}@{version}",
            file=sys.stderr,
        )
        return 1

    print(
        f"provision-cargo-tool: provisioned and cached verified {tool}@{version} "
        f"(binary_sha256={expected_binary_sha256}, version={post_detail})"
    )
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Verify a cached Cargo tool binary against ci/tools.lock.toml or provision it "
            "from a digest-pinned HTTPS release archive"
        )
    )
    parser.add_argument("--tool", required=True)
    parser.add_argument("--subcommand", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--toolchain", required=True)
    parser.add_argument("--runner", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--install-format", required=True)
    parser.add_argument("--lockfile")
    parser.add_argument("--archive-path")
    parser.add_argument("--cache-dir")
    parser.add_argument("--bin-dir")
    parser.add_argument("--kani-home")
    parser.add_argument("--rustup-home")
    parser.add_argument("--verify-only", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    return provision_tool(parse_args(sys.argv[1:] if argv is None else argv))


if __name__ == "__main__":
    raise SystemExit(main())
