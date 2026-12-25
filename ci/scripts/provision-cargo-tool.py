#!/usr/bin/env python3
"""Verify a cached Cargo tool binary or provision it from a digest-pinned release archive.

Treats any restored cache directory strictly as untrusted input and anchors provenance in
Git-tracked `ci/tools.lock.toml`:
1. Requires Python >= 3.11 and loads the pinned `url`, `archive_sha256`, `archive_member`, and
   `binary_sha256` for `(tool, target)` from `ci/tools.lock.toml`.
2. Rejects symlinks, unexpected cache entries, unsafe POSIX ownership/permissions (group- or
   world-writable files/directories), oversized files, or mismatched `identity.json` fields.
3. Compares the cached binary SHA-256 against the Git-tracked `binary_sha256` BEFORE executing
   any byte from the cache, then executes `<staged-copy> <subcommand> --version` from a private
   `0o700` staging directory (never executing directly from the cache path).
4. Installs verified binaries atomically into `--bin-dir` (or `$CARGO_HOME/bin`, ignoring
   `CARGO_INSTALL_ROOT`) without invoking `chmod(2)` (using `os.open(..., mode)` so sandboxed
   environments remain safe).
5. On cache miss or any verification failure, clears stale cache/binary state, downloads the
   HTTPS release archive (or reads `--archive-path` in offline test runs), verifies
   `archive_sha256`, extracts only the exact pinned `archive_member` (rejecting symlinks,
   path traversal, duplicates, and size bombs), verifies `binary_sha256` BEFORE running
   `--version` in a private staging directory, and atomically installs both `--bin-dir` and
   the cache directory.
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
MAX_LOCKFILE_BYTES = 256 * 1024
MAX_IDENTITY_BYTES = 4096
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_BINARY_BYTES = 256 * 1024 * 1024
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


def download_https_archive(url: str) -> bytes:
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
                    if total > MAX_ARCHIVE_BYTES:
                        raise ValueError(
                            f"archive exceeds maximum allowed size ({MAX_ARCHIVE_BYTES} bytes)"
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
    if os.path.normcase(os.path.abspath(cache_dir)) == os.path.normcase(os.path.abspath(bin_dir)):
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
    parser.add_argument("--verify-only", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    return provision_tool(parse_args(sys.argv[1:] if argv is None else argv))


if __name__ == "__main__":
    raise SystemExit(main())
