#!/usr/bin/env python3
"""
mrimg_extract.py — Extract files from Macrium Reflect .mrimg images

Strips the 4-byte marker format (00 00 00 XX, XX>=0x80) that Macrium
inserts every ~35 bytes, then scans for recoverable files by signature.

Usage:
    python3 mrimg_extract.py <file.mrimg> --scan          # Scan for file signatures
    python3 mrimg_extract.py <file.mrimg> --extract-all    # Extract all found files
    python3 mrimg_extract.py <file.mrimg> --extract-raw    # Extract raw stripped data
"""

import os
import sys
import struct
import argparse


# File signatures for recovery
SIGNATURES = {
    "jpeg": (b"\xff\xd8\xff", b"\xff\xd9", ".jpg"),
    "png": (b"\x89PNG\r\n\x1a\n", None, ".png"),
    "pdf": (b"%PDF", b"%%EOF", ".pdf"),
    "zip": (b"PK\x03\x04", None, ".zip"),
    "exe": (b"MZ", None, ".exe"),
    "rar": (b"Rar!\x1a\x07", None, ".rar"),
    "gif": (b"GIF8", b"\x00\x3b", ".gif"),
    "bmp": (b"BM", None, ".bmp"),
    "doc": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", None, ".doc"),
}


def strip_markers(data):
    """Remove 4-byte markers (00 00 00 XX where XX >= 0x80) from data."""
    clean = bytearray()
    i = 0
    markers = 0
    while i < len(data):
        if (
            i + 3 < len(data)
            and data[i] == 0
            and data[i + 1] == 0
            and data[i + 2] == 0
            and data[i + 3] >= 0x80
        ):
            markers += 1
            i += 4
        else:
            clean.append(data[i])
            i += 1
    return bytes(clean), markers


def scan_signatures(filepath, chunk_size=50 * 1024 * 1024, max_scan=None):
    """Scan an .mrimg file for known file signatures."""
    filesize = os.path.getsize(filepath)
    if max_scan is None:
        max_scan = filesize

    found = []
    offset = 0

    with open(filepath, "rb") as f:
        while offset < min(filesize, max_scan):
            f.seek(offset)
            data = f.read(min(chunk_size, filesize - offset))
            if not data:
                break

            for sig_name, (header, footer, ext) in SIGNATURES.items():
                idx = 0
                while True:
                    idx = data.find(header, idx)
                    if idx == -1:
                        break
                    abs_pos = offset + idx
                    found.append(
                        {
                            "type": sig_name,
                            "offset": abs_pos,
                            "ext": ext,
                            "footer": footer,
                        }
                    )
                    idx += 1

            offset += chunk_size

    return found


def extract_file(filepath, sig_offset, footer=None, max_size=5 * 1024 * 1024):
    """Extract a file from an .mrimg starting at sig_offset, stripping markers."""
    with open(filepath, "rb") as f:
        f.seek(sig_offset)
        raw = f.read(max_size)

    clean, _ = strip_markers(raw)

    if footer:
        end = clean.find(footer)
        if end >= 0:
            clean = clean[: end + len(footer)]

    return clean


def main():
    parser = argparse.ArgumentParser(
        description="Extract files from Macrium Reflect .mrimg images"
    )
    parser.add_argument("file", help="Path to .mrimg file")
    parser.add_argument(
        "--scan",
        action="store_true",
        help="Scan for file signatures",
    )
    parser.add_argument(
        "--extract-all",
        action="store_true",
        help="Extract all found files",
    )
    parser.add_argument(
        "--extract-raw",
        action="store_true",
        help="Extract raw marker-stripped partition data",
    )
    parser.add_argument(
        "--output", "-o", default="./recovered", help="Output directory"
    )
    parser.add_argument(
        "--max-scan",
        type=int,
        default=None,
        help="Maximum bytes to scan (default: entire file)",
    )

    args = parser.parse_args()

    if not os.path.exists(args.file):
        print(f"Error: {args.file} not found")
        sys.exit(1)

    if args.scan or args.extract_all:
        print(f"Scanning {args.file} for file signatures...")
        found = scan_signatures(args.file, max_scan=args.max_scan)

        # Group by type
        from collections import Counter

        type_counts = Counter(f["type"] for f in found)
        print(f"\nFound {len(found)} file signatures:")
        for sig_type, count in sorted(type_counts.items()):
            print(f"  {sig_type}: {count}")

        if args.extract_all and found:
            os.makedirs(args.output, exist_ok=True)
            extracted = 0
            for i, sig in enumerate(found):
                try:
                    data = extract_file(
                        args.file, sig["offset"], footer=sig.get("footer")
                    )
                    if len(data) > 100:  # Skip tiny fragments
                        outpath = os.path.join(
                            args.output, f"{sig['type']}_{i:04d}{sig['ext']}"
                        )
                        with open(outpath, "wb") as out:
                            out.write(data)
                        extracted += 1
                        print(
                            f"  Extracted: {outpath} ({len(data)} bytes)"
                        )
                except Exception as e:
                    print(f"  Error extracting {sig['type']} at {sig['offset']}: {e}")

            print(f"\nExtracted {extracted} files to {args.output}/")

    elif args.extract_raw:
        print(f"Extracting raw marker-stripped data from {args.file}...")
        filesize = os.path.getsize(args.file)

        os.makedirs(args.output, exist_ok=True)
        outpath = os.path.join(args.output, "partition_raw.bin")

        total_written = 0
        total_markers = 0

        with open(args.file, "rb") as f:
            f.seek(13)  # Skip Macrium header
            with open(outpath, "wb") as out:
                while True:
                    chunk = f.read(1024 * 1024)
                    if not chunk:
                        break
                    clean, markers = strip_markers(chunk)
                    out.write(clean)
                    total_written += len(clean)
                    total_markers += markers

        print(
            f"Written: {total_written / (1024 * 1024):.1f} MB "
            f"({total_markers} markers removed)"
        )
        print(f"Output: {outpath}")

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
