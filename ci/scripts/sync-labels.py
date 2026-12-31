#!/usr/bin/env python3
"""Idempotent repository label synchronization via the `gh` CLI.

Dry-run by default; pass `--apply` to execute planned mutations. Never deletes labels.
Run `cargo xtask policy-check` before `--apply` for canonical description hygiene and
cross-file YAML label validation.
"""

import argparse
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SPEC = REPO_ROOT / ".github" / "labels.json"

RENAMES = {
    "bug": "kind/bug",
    "enhancement": "kind/feature",
    "documentation": "kind/docs",
    "wontfix": "status/declined",
}

# Permitted <group>/<slug> prefixes kept in parity with `xtask/src/policy/labels.rs`.
# The initial 38-label catalog ships kind (10), area (13), status (6), priority (4),
# release (3), and community (2).
ALLOWED_PREFIXES = ("kind", "area", "priority", "release", "status")

# Standard top-level community labels admitted under "group": "community".
COMMUNITY = ("good first issue", "help wanted")

# Forbidden 6-hex colors kept in parity with `xtask/src/policy/labels.rs`:
# e4e669 (invalid), cfd3d7 (duplicate), and d876e3 (question) belong to surviving default labels.
RESERVED = ("e4e669", "cfd3d7", "d876e3")

MAX_DESCRIPTION_CHARS = 100

NAME = re.compile(
    r"^((?:"
    + "|".join(re.escape(p) for p in ALLOWED_PREFIXES)
    + r")/[a-z0-9-]+|"
    + "|".join(re.escape(c) for c in COMMUNITY)
    + r")$"
)
COLOR = re.compile(r"^[0-9a-f]{6}$")
OWNER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$")
REPO_NAME = re.compile(r"^[A-Za-z0-9._-]{1,100}$")


def validate_repo(repo):
    parts = repo.split("/")
    if len(parts) != 2:
        sys.exit(f"invalid repository: {repo!r}")
    owner, name = parts
    if not OWNER.fullmatch(owner) or not REPO_NAME.fullmatch(name) or name in (".", ".."):
        sys.exit(f"invalid repository: {repo!r}")
    return repo


def read_regular_text_file(path):
    """Read a regular UTF-8 text file, rejecting symlinks and non-regular paths.

    Requests `O_NOFOLLOW` and compares `(st_dev, st_ino)` across `lstat`/`fstat` where
    exposed by the host OS (Unix/POSIX). On Windows, where `O_NOFOLLOW` is absent and
    `(st_dev, st_ino)` may be zero, regular-file checks still run on both the path and
    opened handle.
    """
    try:
        lst = os.lstat(path)
    except OSError as err:
        sys.exit(f"failed to stat label catalog {path}: {err}")
    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode):
        sys.exit(
            f"invalid label catalog path {path}: expected regular file "
            "(symlinks and non-regular files are forbidden)"
        )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as err:
        sys.exit(f"failed to open label catalog {path}: {err}")
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            sys.exit(
                f"invalid label catalog path {path}: opened descriptor is not a regular file"
            )
        if (lst.st_dev, lst.st_ino) != (0, 0) and (fst.st_dev, fst.st_ino) != (
            lst.st_dev,
            lst.st_ino,
        ):
            sys.exit(f"invalid label catalog path {path}: file identity changed during open")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = None
            return handle.read()
    except (OSError, UnicodeDecodeError) as err:
        sys.exit(f"failed to read label catalog {path}: {err}")
    finally:
        if fd is not None:
            os.close(fd)


def gh(*args):
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True).stdout


def reject_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON object key: {key!r}")
        obj[key] = value
    return obj


def load_json_strict(text):
    try:
        return json.loads(text, object_pairs_hook=reject_duplicate_keys)
    except ValueError as err:
        sys.exit(f"invalid label catalog JSON: {err}")


def expected_group(name):
    if name in COMMUNITY:
        return "community"
    return name.split("/", 1)[0]


def fold_ascii_label_name(name):
    """ASCII case fold matching Rust `str::to_ascii_lowercase` for the ASCII catalog grammar."""
    return "".join(ch.lower() if "A" <= ch <= "Z" else ch for ch in name)


def format_subprocess_error(err):
    stderr = (getattr(err, "stderr", None) or "").strip()
    return f"{err}: {stderr}" if stderr else str(err)


def validate(spec):
    if not isinstance(spec, list) or not spec:
        sys.exit("invalid label catalog: expected non-empty list")
    required_keys = {"name", "color", "description", "group"}
    seen_names = set()
    seen_colors = set(RESERVED)
    declared = set()
    for idx, entry in enumerate(spec):
        if not isinstance(entry, dict) or set(entry.keys()) != required_keys:
            sys.exit(f"invalid label entry #{idx}")
        name = entry["name"]
        color = entry["color"]
        description = entry["description"]
        group = entry["group"]
        if not all(isinstance(v, str) for v in (name, color, description, group)):
            sys.exit(f"invalid label field type at entry #{idx}")
        folded = fold_ascii_label_name(name)
        if folded in seen_names:
            sys.exit(f"duplicate label names: {name}")
        seen_names.add(folded)
        if not NAME.fullmatch(name) or not COLOR.fullmatch(color):
            sys.exit(f"invalid label: {name}")
        if group != expected_group(name):
            sys.exit(f"invalid label group: {name}")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in description):
            sys.exit(f"invalid description control character: {name}")
        if not description.strip() or len(description) > MAX_DESCRIPTION_CHARS:
            sys.exit(f"invalid description length: {name}")
        if color in seen_colors:
            sys.exit(f"colour not unique or reserved: {color} ({name})")
        seen_colors.add(color)
        declared.add(name)
    for old, target in RENAMES.items():
        if target not in declared:
            sys.exit(f"rename target not declared in catalog: {old} -> {target}")


def list_live_labels(repo):
    try:
        raw = gh("api", "--paginate", "--slurp", f"repos/{repo}/labels?per_page=100")
    except (subprocess.CalledProcessError, OSError) as err:
        sys.exit(f"failed to list live GitHub labels for {repo}: {format_subprocess_error(err)}")
    try:
        pages = json.loads(raw)
    except (ValueError, TypeError) as err:
        sys.exit(f"invalid GitHub labels API JSON for {repo}: {err}")
    if not isinstance(pages, list):
        sys.exit("unexpected GitHub labels API response")
    items = []
    for page in pages:
        if isinstance(page, list):
            items.extend(page)
        elif isinstance(page, dict):
            items.append(page)
        else:
            sys.exit("unexpected GitHub labels API page entry")
    live_by_folded = {}
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            sys.exit(f"unexpected GitHub labels API item #{idx}: expected JSON object")
        actual_name = item.get("name")
        if not isinstance(actual_name, str) or not actual_name:
            sys.exit(f"unexpected GitHub labels API item #{idx}: missing non-empty string 'name'")
        raw_color = item.get("color")
        if raw_color is None:
            raw_color = ""
        elif not isinstance(raw_color, str):
            sys.exit(
                f"unexpected GitHub labels API item #{idx} ({actual_name!r}): non-string 'color'"
            )
        raw_description = item.get("description")
        if raw_description is None:
            raw_description = ""
        elif not isinstance(raw_description, str):
            sys.exit(
                f"unexpected GitHub labels API item #{idx} ({actual_name!r}): "
                "non-string 'description'"
            )
        folded = fold_ascii_label_name(actual_name)
        entry = {
            "name": actual_name,
            "color": raw_color,
            "description": raw_description,
        }
        live_by_folded.setdefault(folded, []).append(entry)
    ambiguous = {
        folded: [e["name"] for e in entries]
        for folded, entries in live_by_folded.items()
        if len(entries) > 1
    }
    if ambiguous:
        sys.exit(f"ambiguous live labels differing only by case: {ambiguous}")
    return {folded: entries[0] for folded, entries in live_by_folded.items()}


def escape_search_value(value):
    return value.replace("\\", "\\\\").replace('"', '\\"')


def usage(repo, name):
    escaped = escape_search_value(name)
    q = f'repo:{repo} label:"{escaped}"'
    try:
        out = gh("api", "-X", "GET", "search/issues", "-f", f"q={q}", "--jq", ".total_count")
        return int(out.strip()), None
    except (subprocess.CalledProcessError, OSError, ValueError, TypeError) as err:
        return "unknown", format_subprocess_error(err)


def plan_operations(repo, spec, live_by_folded):
    spec_by_folded = {fold_ascii_label_name(entry["name"]): entry for entry in spec}
    planned_live = {folded: dict(entry) for folded, entry in live_by_folded.items()}
    ops = []

    for old, new in RENAMES.items():
        old_key = fold_ascii_label_name(old)
        new_key = fold_ascii_label_name(new)
        old_entry = planned_live.get(old_key)
        new_entry = planned_live.get(new_key)
        if old_entry is not None and new_entry is not None:
            sys.exit(
                f"ambiguous rename conflict: live labels {old_entry['name']!r} and "
                f"{new_entry['name']!r} both match rename {old!r} -> {new!r}"
            )
        if old_entry is not None:
            target = spec_by_folded[new_key]
            ops.append(
                [
                    "label",
                    "edit",
                    old_entry["name"],
                    "-R",
                    repo,
                    "--name",
                    target["name"],
                    "--color",
                    target["color"],
                    "--description",
                    target["description"],
                ]
            )
            planned_live.pop(old_key)
            planned_live[new_key] = {
                "name": target["name"],
                "color": target["color"],
                "description": target["description"],
            }

    for entry in sorted(spec, key=lambda x: x["name"]):
        folded = fold_ascii_label_name(entry["name"])
        cur = planned_live.get(folded)
        if cur is None:
            ops.append(
                [
                    "label",
                    "create",
                    entry["name"],
                    "-R",
                    repo,
                    "--color",
                    entry["color"],
                    "--description",
                    entry["description"],
                    "--force",
                ]
            )
            planned_live[folded] = {
                "name": entry["name"],
                "color": entry["color"],
                "description": entry["description"],
            }
        elif cur["name"] != entry["name"]:
            ops.append(
                [
                    "label",
                    "edit",
                    cur["name"],
                    "-R",
                    repo,
                    "--name",
                    entry["name"],
                    "--color",
                    entry["color"],
                    "--description",
                    entry["description"],
                ]
            )
            planned_live[folded] = {
                "name": entry["name"],
                "color": entry["color"],
                "description": entry["description"],
            }
        elif cur["color"].lower() != entry["color"] or cur["description"] != entry["description"]:
            ops.append(
                [
                    "label",
                    "edit",
                    cur["name"],
                    "-R",
                    repo,
                    "--color",
                    entry["color"],
                    "--description",
                    entry["description"],
                ]
            )
            planned_live[folded] = {
                "name": entry["name"],
                "color": entry["color"],
                "description": entry["description"],
            }

    return ops, planned_live


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--repo", required=True)
    p.add_argument("--spec", type=Path, default=DEFAULT_SPEC)
    p.add_argument("--apply", action="store_true")
    a = p.parse_args(argv)
    validate_repo(a.repo)
    spec = load_json_strict(read_regular_text_file(a.spec))
    validate(spec)
    live_by_folded = list_live_labels(a.repo)
    ops, planned_live = plan_operations(a.repo, spec, live_by_folded)

    applied = 0
    failed_ops = []
    for op in ops:
        print(("APPLY " if a.apply else "DRY-RUN ") + json.dumps(op))
        if a.apply:
            try:
                gh(*op)
                applied += 1
            except (subprocess.CalledProcessError, OSError) as err:
                failed_ops.append(
                    {
                        "op": op,
                        "returncode": getattr(err, "returncode", None),
                        "stderr": (getattr(err, "stderr", None) or str(err)).strip(),
                    }
                )

    refresh_error = None
    if a.apply:
        try:
            inventory_source = list_live_labels(a.repo)
        except (subprocess.CalledProcessError, OSError, ValueError, TypeError, SystemExit) as err:
            inventory_source = None
            refresh_error = format_subprocess_error(err)
    else:
        inventory_source = planned_live

    if inventory_source is None:
        print(
            json.dumps(
                {
                    "undeclared_inventory": "unavailable",
                    "error": refresh_error or "failed to refresh live labels after apply",
                }
            )
        )
    else:
        declared_folded = {fold_ascii_label_name(entry["name"]) for entry in spec}
        undeclared_entries = [
            entry
            for folded, entry in inventory_source.items()
            if folded not in declared_folded
        ]
        for entry in sorted(undeclared_entries, key=lambda x: x["name"]):
            count, err = usage(a.repo, entry["name"])
            record = {"undeclared": entry["name"], "issues_and_prs_all_states": count}
            if err is not None:
                record["lookup_error"] = err
            print(json.dumps(record))

    if a.apply and (failed_ops or refresh_error is not None):
        summary = {
            "planned": len(ops),
            "applied": applied,
            "failed": len(failed_ops),
            "errors": failed_ops,
        }
        if refresh_error is not None:
            summary["refresh_error"] = refresh_error
        print(json.dumps({"apply_summary": summary}))
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
