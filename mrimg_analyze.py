#!/usr/bin/env python3
"""
mrimg_analyze.py — Analyze Macrium Reflect .mrimg backup images

Usage:
    python3 mrimg_analyze.py <file.mrimg>
    python3 mrimg_analyze.py <file.mrimg> --dump-metadata
    python3 mrimg_analyze.py <file.mrimg> --entropy-map
    python3 mrimg_analyze.py <file.mrimg> --find-partitions
"""

import struct
import sys
import os
import math
import re
import argparse


def read_header(f):
    """Parse the 13-byte MRIMG file header."""
    f.seek(0)
    header = f.read(13)
    if len(header) < 13:
        return None

    return {
        "raw": header.hex(),
        "version_or_type": header[0],
        "flags": struct.unpack("<H", header[1:3])[0],
        "reserved": struct.unpack("<I", header[3:7])[0],
        "partition_flag": header[7],
        "block_info": header[8:13].hex(),
    }


def calc_entropy(data):
    """Calculate Shannon entropy of a byte sequence."""
    if not data:
        return 0.0
    freq = {}
    for b in data:
        freq[b] = freq.get(b, 0) + 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def find_partitions(f, filesize, scan_limit=None):
    """Find partition boot sector signatures in the image."""
    if scan_limit is None:
        scan_limit = filesize

    partitions = []
    chunk_size = 10 * 1024 * 1024

    # Search for NTFS boot sectors
    offset = 0
    while offset < scan_limit:
        f.seek(offset)
        data = f.read(min(chunk_size + 100, scan_limit - offset))
        if not data:
            break

        idx = 0
        while True:
            idx = data.find(b"\xeb\x52\x90NTFS    ", idx)
            if idx == -1:
                break
            abs_pos = offset + idx
            f.seek(abs_pos)
            boot = f.read(512)
            bps = struct.unpack("<H", boot[11:13])[0]
            spc = boot[13]
            # Validate: real NTFS boot sectors have BPS=512 and reasonable SPC
            if bps == 512 and spc in (1, 2, 4, 8, 16, 32, 64, 128):
                partitions.append(
                    {
                        "type": "NTFS",
                        "offset": abs_pos,
                        "bytes_per_sector": bps,
                        "sectors_per_cluster": spc,
                    }
                )
            idx += 1

        offset += chunk_size

    # Search for FAT32 boot sectors
    offset = 0
    while offset < scan_limit:
        f.seek(offset)
        data = f.read(min(chunk_size + 100, scan_limit - offset))
        if not data:
            break

        idx = 0
        while True:
            idx = data.find(b"FAT32   ", idx)
            if idx == -1:
                break
            abs_pos = offset + idx
            # FAT32 FS type string is at offset 0x52 in boot sector
            boot_start = abs_pos - 0x52
            if boot_start >= 0:
                f.seek(boot_start)
                boot = f.read(512)
                if boot[0] in (0xEB, 0xE9):  # Valid jump instruction
                    bps = struct.unpack("<H", boot[11:13])[0]
                    spc = boot[13]
                    oem = boot[3:11].decode("ascii", errors="replace").strip()
                    partitions.append(
                        {
                            "type": "FAT32",
                            "offset": boot_start,
                            "bytes_per_sector": bps,
                            "sectors_per_cluster": spc,
                            "oem_id": oem,
                        }
                    )
            idx += 1

        offset += chunk_size

    # Deduplicate (backup boot sectors)
    seen_offsets = set()
    unique = []
    for p in partitions:
        # Consider partitions within 64KB as duplicates
        is_dup = False
        for seen in seen_offsets:
            if abs(p["offset"] - seen) < 65536:
                is_dup = True
                break
        if not is_dup:
            unique.append(p)
            seen_offsets.add(p["offset"])

    return unique


def extract_metadata(f, filesize, scan_limit=None):
    """Extract readable metadata (XML, logs) from the image."""
    if scan_limit is None:
        scan_limit = min(filesize, 500 * 1024 * 1024)

    metadata = []
    chunk_size = 10 * 1024 * 1024

    search_terms = [
        (b"<?xml", "XML"),
        (b"Macrium Reflect", "Macrium Log"),
        (b"<html>", "HTML"),
        (b"ComputerName", "Computer Name"),
        (b"BackupType", "Backup Type"),
    ]

    offset = 0
    while offset < scan_limit:
        f.seek(offset)
        data = f.read(min(chunk_size + 1024, scan_limit - offset))
        if not data:
            break

        for term, label in search_terms:
            idx = 0
            while True:
                idx = data.find(term, idx)
                if idx == -1:
                    break
                abs_pos = offset + idx
                # Extract surrounding context
                ctx_start = max(0, idx - 20)
                ctx_end = min(len(data), idx + 500)
                context = data[ctx_start:ctx_end]
                # Clean to readable text
                text = "".join(
                    chr(b) if 32 <= b < 127 or b in (10, 13, 9) else ""
                    for b in context
                )
                metadata.append(
                    {"type": label, "offset": abs_pos, "text": text[:300]}
                )
                idx += 1

        offset += chunk_size

    return metadata


def extract_strings(f, filesize, min_length=12, scan_limit=None):
    """Extract all readable strings from key areas of the file."""
    if scan_limit is None:
        scan_limit = min(filesize, 500 * 1024 * 1024)

    strings = []
    regions = [
        ("Header area", 0, min(1024 * 1024, scan_limit)),
        ("End of file", max(0, filesize - 1024 * 1024), filesize),
    ]

    for name, start, end in regions:
        f.seek(start)
        data = f.read(end - start)
        current = []
        for i, b in enumerate(data):
            if 32 <= b < 127:
                current.append(chr(b))
            else:
                if len(current) >= min_length:
                    s = "".join(current)
                    strings.append(
                        {"region": name, "offset": start + i - len(current), "text": s}
                    )
                current = []

    return strings


def entropy_map(f, filesize, block_size=65536, max_blocks=1000):
    """Generate an entropy map of the file."""
    blocks = min(max_blocks, filesize // block_size)
    entries = []

    for i in range(blocks):
        offset = i * block_size
        f.seek(offset)
        data = f.read(block_size)
        ent = calc_entropy(data)
        entries.append((offset, ent))

    return entries


def print_info(filepath):
    """Print comprehensive information about an .mrimg file."""
    filesize = os.path.getsize(filepath)

    with open(filepath, "rb") as f:
        # Header
        header = read_header(f)
        print("=" * 60)
        print(f"MRIMG Analysis: {os.path.basename(filepath)}")
        print("=" * 60)
        print(f"\nFile size: {filesize:,} bytes ({filesize / (1024**3):.2f} GB)")
        print(f"\nHeader (13 bytes):")
        print(f"  Raw hex:        {header['raw']}")
        print(f"  Version/Type:   0x{header['version_or_type']:02x}")
        print(f"  Flags:          0x{header['flags']:04x}")
        print(f"  Reserved:       {header['reserved']}")
        print(f"  Partition flag: {header['partition_flag']}")
        print(f"  Block info:     {header['block_info']}")

        # Partitions
        print(f"\nScanning for partitions (first 500MB)...")
        partitions = find_partitions(f, filesize, scan_limit=500 * 1024 * 1024)
        if partitions:
            print(f"  Found {len(partitions)} partition(s):")
            for i, p in enumerate(partitions):
                print(
                    f"    [{i+1}] {p['type']} at offset {p['offset']:,} "
                    f"(BPS={p['bytes_per_sector']}, SPC={p['sectors_per_cluster']})"
                )
        else:
            print("  No partition boot sectors found")

        # Key metadata
        print(f"\nExtracting metadata...")
        metadata = extract_metadata(f, filesize)
        xml_count = sum(1 for m in metadata if m["type"] == "XML")
        log_count = sum(1 for m in metadata if m["type"] == "Macrium Log")
        print(f"  Found {xml_count} XML fragments, {log_count} Macrium log entries")

        for m in metadata:
            if m["type"] == "Macrium Log" and "Ve" in m["text"]:
                print(f"\n  Macrium Log at offset {m['offset']:,}:")
                print(f"    {m['text'][:200]}")

        # Entropy summary
        print(f"\nEntropy analysis (first 10MB)...")
        entries = entropy_map(f, filesize, block_size=65536, max_blocks=160)
        low = [e for _, e in entries if e < 5.0]
        mid = [e for _, e in entries if 5.0 <= e < 7.5]
        high = [e for _, e in entries if e >= 7.5]
        print(f"  Low entropy (<5.0):    {len(low)} blocks")
        print(f"  Medium (5.0-7.5):      {len(mid)} blocks")
        print(f"  High entropy (>=7.5):  {len(high)} blocks")
        if high:
            first_high_offset = next(off for off, e in entries if e >= 7.5)
            print(
                f"  Compressed data starts around offset {first_high_offset:,} "
                f"({first_high_offset / 1024:.0f} KB)"
            )


def print_entropy_map(filepath):
    """Print detailed entropy map."""
    filesize = os.path.getsize(filepath)

    with open(filepath, "rb") as f:
        print(f"Entropy map for {os.path.basename(filepath)}")
        print(f"{'Offset':>12} {'KB':>8} {'Entropy':>8}  {'Visual'}")
        print("-" * 70)

        entries = entropy_map(f, filesize, block_size=4096, max_blocks=5000)
        for offset, ent in entries:
            bar = "#" * int(ent * 4)
            print(f"  {offset:>10}  {offset // 1024:>6}  {ent:>7.3f}  {bar}")


def print_metadata(filepath):
    """Print all extracted metadata."""
    filesize = os.path.getsize(filepath)

    with open(filepath, "rb") as f:
        print(f"Metadata from {os.path.basename(filepath)}")
        print("=" * 60)

        metadata = extract_metadata(f, filesize)
        for m in metadata:
            print(f"\n[{m['type']}] at offset {m['offset']:,}")
            print(f"  {m['text'][:300]}")

        print(f"\nReadable strings:")
        print("-" * 40)
        strings = extract_strings(f, filesize)
        for s in strings[:50]:
            print(f"  {s['region']} @ {s['offset']:,}: {s['text'][:100]}")


def main():
    parser = argparse.ArgumentParser(
        description="Analyze Macrium Reflect .mrimg backup images"
    )
    parser.add_argument("file", help="Path to .mrimg file")
    parser.add_argument(
        "--dump-metadata",
        action="store_true",
        help="Dump all metadata and strings",
    )
    parser.add_argument(
        "--entropy-map",
        action="store_true",
        help="Show detailed entropy map",
    )
    parser.add_argument(
        "--find-partitions",
        action="store_true",
        help="Scan entire file for partitions",
    )

    args = parser.parse_args()

    if not os.path.exists(args.file):
        print(f"Error: File not found: {args.file}")
        sys.exit(1)

    if args.dump_metadata:
        print_metadata(args.file)
    elif args.entropy_map:
        print_entropy_map(args.file)
    elif args.find_partitions:
        filesize = os.path.getsize(args.file)
        with open(args.file, "rb") as f:
            partitions = find_partitions(f, filesize, scan_limit=filesize)
            for i, p in enumerate(partitions):
                print(
                    f"[{i+1}] {p['type']} at offset {p['offset']:,} "
                    f"({p['offset'] / (1024**2):.1f} MB)"
                )
    else:
        print_info(args.file)


if __name__ == "__main__":
    main()
