"""Verify with Android build-tools, then pin the sole APK v2 signer."""
import hashlib
from pathlib import Path
import subprocess
import sys
import zipfile

PIN = "73e30952830f20d20a7688dfd4fd1823dc77b4f99b90512dd1a4615d8825b6ae"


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
    return hashlib.sha256(next(records(certificates))).hexdigest()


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
        print(f"Verified {path.name}: {digest}")
