"""Verify with Android build-tools, then pin the sole APK v2 signer."""
import hashlib
import io
from pathlib import Path
import subprocess
import sys
import zipfile

SIZE, PIN = (Path(__file__).resolve().parents[1] / "manager-cert.txt").read_text().split()


def records(data, width=4):
    while data:
        size = int.from_bytes(data[:width], "little")
        if not size or size + width > len(data):
            raise ValueError("Invalid signing record")
        yield data[width:width + size]
        data = data[width + size:]


def fingerprint(apk):
    # repack_apk_multi.py signs v2 only. Reject missing or multiple v2 signers.
    with zipfile.ZipFile(apk) as archive:
        end = archive.start_dir
    with apk.open("rb") as stream:
        stream.seek(end - 24)
        size = int.from_bytes(stream.read(8), "little")
        if stream.read(16) != b"APK Sig Block 42" or not 24 < size <= end - 8:
            raise ValueError("Invalid APK signing block")
        stream.seek(end - size)
        pairs = records(stream.read(size - 24), 8)
        block, = (item[4:] for item in pairs if item[:4] == bytes.fromhex("1a870971"))
    signers, = records(block)
    signer, = records(signers)
    signed_data, _, _ = records(signer)
    # Additional attributes can be empty. Only read digests and certificates.
    fields = records(signed_data)
    next(fields)
    certificates = next(fields)
    cert = next(records(certificates))
    if len(cert) != int(SIZE):
        raise ValueError(f"Unexpected certificate length: {len(cert)}")
    return hashlib.sha256(cert).hexdigest()


def verify_modules(apk):
    checked = 0
    with zipfile.ZipFile(apk) as archive:
        for name in archive.namelist():
            if not name.endswith("/libksud.so") or "/riscv64/" in name:
                continue
            with zipfile.ZipFile(io.BytesIO(archive.read(name))) as modules:
                entries = [n for n in modules.namelist() if n.endswith("_kernelsu.ko")]
                if not entries:
                    raise ValueError(f"No kernel modules in {name}")
                for entry in entries:
                    if PIN.encode("ascii") + bytes(1) not in modules.read(entry):
                        raise ValueError(f"Missing signing pin in {name}/{entry}")
                    checked += 1
    if not checked and "-riscv64-" not in apk.name:
        raise ValueError(f"No supported embedded modules in {apk.name}")
    return checked


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from repack_apk import find_android_tool

    tool = find_android_tool("apksigner")
    if not tool or len(sys.argv) < 2:
        sys.exit("Missing apksigner or APKs")
    for path in map(Path, sys.argv[1:]):
        subprocess.run([str(tool), "verify", str(path)], check=True)
        digest = fingerprint(path)
        if digest != PIN:
            sys.exit(f"Unexpected certificate for {path.name}: {digest}")
        count = verify_modules(path)
        print(f"Verified {path.name}: {digest}, {count} embedded modules")
