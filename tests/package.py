# SPDX-License-Identifier: Apache-2.0
"""Check that the packager rejects missing mitigations and non-x64 images."""
import importlib.util
from pathlib import Path
import struct
import tempfile
import zipfile

spec=importlib.util.spec_from_file_location("runtime_package", Path(__file__).resolve().parents[1]/"ci/package.py")
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

def image(flags):
    content=bytearray(256)
    content[:2]=b"MZ"
    struct.pack_into("<I",content,60,80)
    content[80:86]=b"PE\0\0\x64\x86"
    struct.pack_into("<H",content,100,152)
    content[104:106]=b"\x0b\x02"
    struct.pack_into("<H",content,174,flags)
    struct.pack_into("<I",content,212,5)
    return content


if __name__=="__main__":
    signed=image(0x4160)
    struct.pack_into("<II",signed,248,256,512)
    short=image(0x4160)
    struct.pack_into("<I",short,212,4)
    for invalid in [b"",image(0x4160)[:81],image(0x4160)[:255],signed,short,
                    *(image(0x4160 ^ flag) for flag in (0x20,0x40,0x100,0x4000))]:
        try:
            module.verify_windows(invalid)
        except ValueError:
            continue
        raise RuntimeError("Packager accepted unsafe input")
    with tempfile.TemporaryDirectory() as folder:
        root=Path(folder)
        dist=root/"dist"
        for config in ("Debug","Release"):
            bin_path=dist/config/"bin"
            bin_path.mkdir(parents=True)
            for fn in ("repcache-pair.exe","mod_repcache.so","repcache.dll"):
                (bin_path/fn).write_bytes(image(0x4160))
        for doc in ("LICENSE","NOTICE"):
            (dist/doc).write_text("fixture")
        for copy in ("first","second"):
            module.package(dist,root/copy)
        first,=(root/"first").glob("*.zip")
        if first.read_bytes()!=(root/"second"/first.name).read_bytes():
            raise RuntimeError("Archive is not deterministic")
        with zipfile.ZipFile(first) as z:
            if len(z.namelist())!=5 or any("Debug" in s for s in z.namelist()):
                raise RuntimeError("Unexpected runtime contents")
        # The module and the program that runs the owner on Windows both carry
        # the mark of a build with the test stand-in.
        for fn in ("mod_repcache.so","repcache-pair.exe"):
            marked=dist/"Release/bin"/fn
            marked.write_bytes(image(0x4160)+b"\0REPCACHE_STAND_IN\0")
            try:
                module.package(dist,root/"third")
            except ValueError:
                pass
            else:
                raise RuntimeError("Packager accepted a test build")
            marked.write_bytes(image(0x4160))
    print("Runtime allowlist, determinism and required Windows protections passed")
