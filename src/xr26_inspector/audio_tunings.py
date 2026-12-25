"""Build XR audio tuning aliases from the installed official firmware volumes."""
from __future__ import annotations

import plistlib
import re
import shlex
from pathlib import PurePosixPath


from .layout import NATIVE_SYSTEM_MOUNT, XR26_MOUNTS

NATIVE_LIBRARY = f"{NATIVE_SYSTEM_MOUNT}/Library/Audio/Tunings/N841"
SYSTEM_LIBRARY = f"{XR26_MOUNTS['XR26-System']}/Library/Audio/Tunings/N841"
DONOR_LIBRARY = f"{XR26_MOUNTS['XR26-System']}/Library/Audio/Tunings/N104"
NATIVE_SYSTEM = f"{NATIVE_SYSTEM_MOUNT}/System/Library/Audio/Tunings"
SYSTEM_SYSTEM = f"{XR26_MOUNTS['XR26-System']}/System/Library/Audio/Tunings"
AUDIO_PREFERENCE = f"{XR26_MOUNTS['XR26-SysOS']}/mobile/Library/Preferences/com.apple.audio.virtualaudio.plist"

PLIST_SUFFIXES = {".austrip", ".aupreset", ".propstrip", ".plist"}
SAFE_FILENAME = re.compile(r"[A-Za-z0-9._-]+\Z")
GRAPH_NAME = re.compile(r"^([ \t]*graphName[ \t]+)([^\r\n]+)", re.MULTILINE)


def _replace_model(value: str) -> str:
    return value.replace("n841", "n104").replace("N841", "N104")


def alias_bytes(filename: str, source: bytes) -> bytes:
    """Change only the routing identifiers that accompany an n104 alias."""
    suffix = PurePosixPath(filename).suffix.lower()
    if suffix in PLIST_SUFFIXES:
        try:
            content = plistlib.loads(source)
        except (ValueError, TypeError, OverflowError, plistlib.InvalidFileException) as exc:
            raise ValueError(f"Invalid XR audio tuning plist: {filename}") from exc
        if not isinstance(content, dict):
            raise ValueError(f"XR audio tuning plist must contain a dictionary: {filename}")
        changed = False
        for key in ("name", "displayname", "graphName"):
            value = content.get(key)
            if isinstance(value, str):
                updated = _replace_model(value)
                if updated != value:
                    content[key] = updated
                    changed = True
        if changed:
            format_ = plistlib.FMT_BINARY if source.startswith(b"bplist00") else plistlib.FMT_XML
            return plistlib.dumps(content, fmt=format_, sort_keys=False)
    elif suffix == ".dspg":
        try:
            text = source.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"Invalid XR audio graph text: {filename}") from exc
        match = GRAPH_NAME.search(text)
        if match:
            updated = _replace_model(match.group(2))
            if updated != match.group(2):
                return (text[:match.start(2)] + updated + text[match.end(2):]).encode("utf-8")
    return source


def _quote(path: str) -> str:
    return shlex.quote(path)


def _file_state(remote, path: str) -> str:
    quoted = _quote(path)
    state = remote.run(f"if [ -L {quoted} ]; then echo LINK; "
                       f"elif [ -f {quoted} ]; then echo FILE; else echo MISSING; fi").strip()
    if state not in {"FILE", "LINK", "MISSING"}:
        raise ValueError(f"Cannot inspect audio tuning file: {path}")
    if state == "LINK":
        raise ValueError(f"Audio tuning path is a symlink: {path}")
    return state


def _read_file(remote, path: str) -> bytes:
    if _file_state(remote, path) != "FILE":
        raise ValueError(f"Required audio tuning file is missing: {path}")
    return remote.run_bytes(f"/bin/cat {_quote(path)}", timeout=120)


def _list_files(remote, directory: str) -> list[str]:
    remote.run(f"[ -d {_quote(directory)} ]")
    output = remote.run(
        f"for entry in {_quote(directory)}/*; do "
        '[ -f "$entry" ] && [ ! -L "$entry" ] || continue; '
        'echo "${entry##*/}"; done')
    names = output.splitlines()
    if not names or any(not SAFE_FILENAME.fullmatch(name) or name in {".", ".."}
                        for name in names) or len(names) != len(set(names)):
        raise ValueError(f"Invalid or empty audio tuning directory: {directory}")
    return sorted(names)


def _copy_tree(remote, source: str, destination: str) -> None:
    result = remote.run(f"/usr/local/bin/xr26_fastcopy --sync-tree "
                        f"{_quote(source)} {_quote(destination)}", timeout=7200)
    if not re.search(r"\berrors=0\b", result):
        raise ValueError(f"Native XR audio tuning copy failed: {destination}")


def _metadata(remote, path: str, *, uid: int, gid: int) -> None:
    file = PurePosixPath(path)
    spec = (". type=dir flags=none\n"
            f"/set type=file uid={uid} gid={gid} mode=0644 flags=none\n"
            f"  {file.name}\n"
            "..\n").encode()
    parent = _quote(str(file.parent))
    remote.run(f"/usr/sbin/mtree -U -e -p {parent} >/dev/null", spec)
    if remote.run(f"/usr/sbin/mtree -e -p {parent}", spec).strip():
        raise ValueError(f"Audio tuning file metadata differs: {path}")


def _directory_metadata(remote, path: str, *, uid: int, gid: int) -> None:
    directory = PurePosixPath(path)
    spec = (". type=dir flags=none\n"
            f"  {directory.name} type=dir uid={uid} gid={gid} mode=0755 flags=none\n"
            "..\n").encode()
    parent = _quote(str(directory.parent))
    remote.run(f"/usr/sbin/mtree -U -e -p {parent} >/dev/null", spec)
    if remote.run(f"/usr/sbin/mtree -e -p {parent}", spec).strip():
        raise ValueError(f"Audio tuning directory metadata differs: {path}")


def _write_file(remote, path: str, content: bytes, *, uid: int = 0,
                gid: int = 0, backup: bool = True) -> str:
    state = _file_state(remote, path)
    if state == "FILE":
        previous = remote.run_bytes(f"/bin/cat {_quote(path)}", timeout=120)
        if previous == content:
            _metadata(remote, path, uid=uid, gid=gid)
            return "reused"
        if backup:
            backup_path = path + ".xr26-original"
            if _file_state(remote, backup_path) == "MISSING":
                remote.run(f"/bin/cat > {_quote(backup_path)}", previous)
                if remote.run_bytes(f"/bin/cat {_quote(backup_path)}", timeout=120) != previous:
                    raise ValueError(f"Audio tuning backup readback failed: {backup_path}")
                _metadata(remote, backup_path, uid=uid, gid=gid)
        _metadata(remote, path, uid=uid, gid=gid)
    remote.run(f"/bin/cat > {_quote(path)}", content)
    if remote.run_bytes(f"/bin/cat {_quote(path)}", timeout=120) != content:
        raise ValueError(f"Audio tuning readback failed: {path}")
    _metadata(remote, path, uid=uid, gid=gid)
    return "repaired" if state == "FILE" else "created"


def stage(remote) -> dict:
    """Install XR calibration, generate aliases, then set the Data routing choice."""
    print("Reading XR audio tunings from the native System volume", flush=True)
    for path in (NATIVE_LIBRARY, NATIVE_SYSTEM + "/N841",
                 NATIVE_SYSTEM + "/IRs/N841", DONOR_LIBRARY + "/AU",
                 DONOR_LIBRARY + "/VPV8", "/mnt10/mobile/Library"):
        remote.run(f"[ -d {_quote(path)} ]")

    aliases: list[tuple[str, bytes]] = []
    source_count = 0
    for subdirectory in ("AU", "VAD", "VPV7"):
        source_directory = NATIVE_LIBRARY + "/" + subdirectory
        for name in _list_files(remote, source_directory):
            alias = _replace_model(name)
            if alias == name:
                continue
            source = _read_file(remote, source_directory + "/" + name)
            source_count += 1
            if source_count % 25 == 0:
                print(f"Read {source_count} XR audio tuning files", flush=True)
            data = alias_bytes(name, source)
            aliases.append((SYSTEM_LIBRARY + "/" + subdirectory + "/" + alias, data))
            if subdirectory == "VPV7":
                aliases.append((SYSTEM_LIBRARY + "/VPV8/" + alias, data))

    system_aliases = (
        (NATIVE_SYSTEM + "/IRs/N841/n841_XTCIR_default.ir",
         SYSTEM_SYSTEM + "/IRs/N841/n104_XTCIR_default.ir"),
        (NATIVE_SYSTEM + "/N841/AU/n841-aumx-3dem-appl.aupreset",
         SYSTEM_SYSTEM + "/N841/AU/n104-aumx-3dem-appl.aupreset"),
    )
    system_data = [(destination, alias_bytes(PurePosixPath(source).name,
                                             _read_file(remote, source)))
                   for source, destination in system_aliases]
    donor_names = {subdirectory: _list_files(remote, DONOR_LIBRARY + "/" + subdirectory)
                   for subdirectory in ("AU", "VPV8")}
    destinations = [destination for destination, _ in aliases + system_data]
    if len(destinations) != len(set(destinations)):
        raise ValueError("XR audio tuning aliases have duplicate destinations")

    preference_state = _file_state(remote, AUDIO_PREFERENCE)
    if preference_state == "FILE":
        try:
            preference = plistlib.loads(_read_file(remote, AUDIO_PREFERENCE))
        except (ValueError, TypeError, OverflowError, plistlib.InvalidFileException) as exc:
            raise ValueError("Invalid VirtualAudio preference plist") from exc
    else:
        preference = {}
    if not isinstance(preference, dict):
        raise ValueError("VirtualAudio preference must contain a dictionary")
    preference["ProductIDOverride"] = 46
    updated_preference = plistlib.dumps(preference, fmt=plistlib.FMT_BINARY, sort_keys=False)

    print("Copying native XR audio tunings", flush=True)
    _copy_tree(remote, NATIVE_LIBRARY, SYSTEM_LIBRARY)
    _copy_tree(remote, NATIVE_SYSTEM + "/N841", SYSTEM_SYSTEM + "/N841")
    _copy_tree(remote, NATIVE_SYSTEM + "/IRs/N841", SYSTEM_SYSTEM + "/IRs/N841")
    remote.run(f"/bin/mkdir -p {_quote(SYSTEM_LIBRARY + '/VPV8')} "
               f"{_quote(str(PurePosixPath(AUDIO_PREFERENCE).parent))}")
    _directory_metadata(remote, SYSTEM_LIBRARY + "/VPV8", uid=0, gid=0)
    _directory_metadata(remote, str(PurePosixPath(AUDIO_PREFERENCE).parent), uid=501, gid=501)

    results = {"alias_created": 0, "alias_repaired": 0, "alias_reused": 0,
               "donor_added": 0, "donor_preserved": 0}
    for index, (destination, content) in enumerate(aliases + system_data, 1):
        outcome = _write_file(remote, destination, content)
        results["alias_" + outcome] += 1
        if index % 25 == 0 or index == len(aliases) + len(system_data):
            print(f"Audio aliases {index}/{len(aliases) + len(system_data)}", flush=True)

    for subdirectory, names in donor_names.items():
        for name in names:
            destination = SYSTEM_LIBRARY + "/" + subdirectory + "/" + name
            if _file_state(remote, destination) == "FILE":
                results["donor_preserved"] += 1
                continue
            content = _read_file(remote, DONOR_LIBRARY + "/" + subdirectory + "/" + name)
            if _write_file(remote, destination, content, backup=False) != "created":
                raise ValueError(f"Donor audio preset changed during staging: {destination}")
            results["donor_added"] += 1

    results["route_preference"] = _write_file(remote, AUDIO_PREFERENCE, updated_preference,
                                               uid=501, gid=501)
    print("XR audio tuning and routing preferences verified", flush=True)
    return results
