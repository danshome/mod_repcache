# SPDX-License-Identifier: Apache-2.0
"""Create a deterministic runtime-only archive after the native tests pass."""
import hashlib
from pathlib import Path
import struct
import sys
import zipfile


def verify_windows(data):
    if len(data) < 64 or not data.startswith(b"MZ"):
        raise ValueError("Expected Windows PE file")
    pe = struct.unpack_from("<I",data,60)[0]
    if pe < 64 or pe+24+152 > len(data) or data[pe:pe+6] != b"PE\x00\x00\x64\x86" or data[pe+24:pe+26] != b"\x0b\x02":
        raise ValueError("Expected a Windows x64 runtime")
    optional = struct.unpack_from("<H", data, pe+20)[0]
    directories = struct.unpack_from("<I", data, pe+24+108)[0]
    if directories < 5 or optional < 112+directories*8 or pe+24+optional > len(data):
        raise ValueError("Incomplete data directories")
    if struct.unpack_from("<II", data, pe+24+112+4*8) != (0,0):
        raise ValueError("Only unsigned build inputs can enter packaging")
    flags = struct.unpack_from("<H",data,pe+24+70)[0]
    # High-entropy ASLR, dynamic base, NX and control flow guard.
    if flags & 0x4160 != 0x4160:
        raise ValueError("Runtime hardening flags are missing")


def package(dist, output):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from release_version import current
    name = f"mod_repcache-{current()}-win64-VS18.zip"
    files = {
        "Release/modules/mod_repcache.so": dist / "Release/bin/mod_repcache.so",
        "Release/bin/repcache.dll": dist / "Release/bin/repcache.dll",
        "Release/bin/repcache-pair.exe": dist / "Release/bin/repcache-pair.exe",
        "LICENSE": dist / "LICENSE",
        "NOTICE": dist / "NOTICE",
    }
    output.mkdir(exist_ok=True)
    target = output / name
    with zipfile.ZipFile(target, "w") as archive:
        for entry, source in files.items():
            data = source.read_bytes()
            if not data:
                raise ValueError(f"Invalid input for {entry}")
            if entry.startswith("Release/"):
                verify_windows(data)
                # A build that hosts the test stand-in for the store node.
                if b"REPCACHE_STAND_IN" in data:
                    raise ValueError("A test build cannot be packaged")
            info = zipfile.ZipInfo(entry)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)
    with zipfile.ZipFile(target) as archive:
        if archive.namelist() != list(files) or archive.testzip() is not None:
            raise ValueError("Runtime archive failed validation")
    for algorithm in ("sha256", "sha512"):
        digest = hashlib.new(algorithm, target.read_bytes()).hexdigest()
        (output / (algorithm.upper() + "SUMS")).write_bytes(f"{digest}  {name}\n".encode())


if __name__ == "__main__":
    package(Path(sys.argv[1]), Path(sys.argv[2]))
