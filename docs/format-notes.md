# MRIMG Format Reverse Engineering Notes

## Format Version
- Version 2 (from embedded HTML log: `<Ver>2</Ver>`)
- Created by Macrium Reflect v5.3.1835

## File Layout

### Overall Structure
```
[13-byte header][Partition 1 data][Partition 2 data]...[Partition N data]
```

### KEY DISCOVERY: Partition Storage
- **FAT32 partitions are stored RAW** — fully readable, valid filesystem, verified with sleuthkit
- **NTFS partitions have BPB modifications** — 13 bytes stripped from the BPB (always-zero fields removed), boot code has 4-byte markers inserted
- **Partitions are stored back-to-back** — `55 AA` boot signature of one partition immediately followed by the next partition's boot sector (e.g., `EB 58 90 MSDOS5.0`)
- FAT32 backup boot sector spacing is preserved correctly (sector 6)

### BPB Stripping (NTFS Partitions)
The NTFS boot sector BPB has 13 bytes of always-zero fields that Macrium strips out:
- `0x0E-0x0F`: Reserved sectors (always 0 in NTFS) — 2 bytes
- `0x10-0x12`: Always 0 — 3 bytes
- `0x13-0x14`: Not used — 2 bytes
- `0x16-0x17`: Always 0 — 2 bytes
- `0x20-0x23`: Always 0 — 4 bytes

Total: 13 bytes stripped, matching the 13-byte Macrium header prepended.

With only 1 zero reinserted at `0x0E`, the media descriptor (`0xF8`), sectors/track (`63`), and heads (`255`) all decode correctly — confirming the stripping hypothesis. The exact insertion mapping for ALL 13 bytes is still being refined.

### Boot Code Markers
Within the NTFS boot code (starting at `0x54`), 4-byte binary markers are inserted:
- `00 00 00 81` appears after `FA 33 C0 8E` (the CLI instruction)
- `00 00 00 80`, `00 00 00 a0` appear throughout the boot code text area
- These may be part of an LZ-style compression or block boundary indicators

### 13-Byte File Header
```
Offset  Hex             Interpretation
------  --------------  ----------------------------------------
0x00    03              Format version? Block type?
0x01    83 F8           Flags/format identifier (0xF883 or 0x83F8)
0x03    00 00 00 00     Reserved or offset
0x07    01              Partition count or flags
0x08    00 00 40 00 84  Block size (0x4000=16384?) or offset
```

### Partition Data
Each partition appears to be stored as:
1. Boot sector (possibly modified/compressed)
2. Sector data (compressed blocks)
3. Some metadata between partitions

### Key Observations

#### Boot Sector Transformation
The NTFS boot sector at offset 13 has been transformed:
- The JMP instruction and OEM ID are intact (`EB 52 90 NTFS    `)
- BPB fields (bytes/sector, sectors/cluster) are correct
- But subsequent fields are shifted/corrupted
- Boot code strings ("BOOTMGR", "A disk read error") are present but shifted by -13 bytes
- Binary markers (`00 00 00 80`, `00 00 00 a0`, etc.) are interspersed

This suggests either:
- Some form of LZ compression with inline references
- A bitmap/metadata overlay on the raw sector data
- Specific zero-byte fields being stripped

#### Data Entropy Profile
```
Offset Range      Entropy    Description
0KB - 150KB       6.2-7.2    Boot sector + NTFS structures (moderate)
150KB - 170KB     2.5-4.2    Low entropy (possibly zeros/sparse data)
170KB - 320KB     5.0-6.6    Mixed readable/binary data
320KB - 500KB     7.0-7.5    Transition to compressed
500KB+            7.94-7.96  Fully compressed data
```

#### FAT32 Partition at ~214MB
- FAT32 boot sector found at file offset 214,239,301
- Backup boot sector at 214,242,373 (exactly 6 sectors = 3072 bytes later)
- This confirms sector-level raw storage within partitions
- Same binary markers interspersed as in NTFS boot sector

#### Compression Characteristics
- NOT standard zlib/gzip/lzma/lz4/bzip2
- Resembles LZNT1 format (2-byte chunk headers with compressed/raw flag)
- But standard LZNT1 decompression produces incorrect results
- First 2 bytes `0x8303` as LZNT1: compressed chunk, payload=772 bytes
- Possibly Microsoft XPRESS or a Macrium custom LZ variant
- Achieves ~10:1 compression (45GB from ~450GB source)

#### Embedded Metadata Locations
```
Offset          Content
143,052         WinRE XML config (HP Recovery Manager)
172,347         WindowsRE XML (WinRE BCD config)
201,680         WindowsRE XML (duplicate)
270,810,315     Macrium Reflect log (plaintext)
319,140         WinRE XML (another copy)
411,022,208     Macrium HTML log with backup details
```

#### Key Values from HTML Log
```xml
<Ver>2</Ver>           <!-- Format version -->
<FileID>1688DFC76E78EF207</FileID>
<Date>42917.847928</Date>  <!-- OLE date: July 1, 2017 -->
```

#### Partition Info from Log
```
Op 1: WINRE,       NTFS,       ~400MB,   235MB used
Op 2: NO NAME,     FAT32(LBA), ~256MB,   92MB used
Op 3: Unformatted, -,          128MB,    -
Op 4: C:,          NTFS,       ~420GB,   370GB used, 49GB free
Op 5: RECOVERY,    -,          ~26GB,    3GB used
```

## Compression Analysis

### LZNT1-like Chunk Headers (Hypothesis)
```
Header: uint16 LE
  Bit 15:    1 = compressed, 0 = uncompressed/raw
  Bits 0-11: (chunk_size - 1) for raw, or (compressed_payload_size - 1) for compressed
  Bits 12-14: possibly sub-type flags

Each chunk decompresses to up to 4096 bytes.
Compressed chunks use LZ77-style (displacement, length) back-references.
```

### Binary Markers in Data
Frequently observed patterns interspersed in readable data:
```
00 00 00 80    — Most common, ~35 byte intervals in early data
00 00 00 a0    — Less common
00 00 XX 80    — Variable middle bytes
01 00 00 00    — Appears near section boundaries
```

These may be:
- Sector allocation bitmap entries
- LZ copy tokens (compressed references)
- Block boundary markers

## Tools Used for Analysis
- `diskutil` — Drive detection and partition info
- `sleuthkit` (fsstat, fls, mmls) — Filesystem analysis
- `7zip` — Archive extraction attempt
- `testdisk` — Partition recovery analysis
- Python `struct`, `zlib`, `lz4` — Binary analysis and decompression attempts
- Custom entropy analysis scripts

## Next Steps
1. Write a tool to identify and extract all partition boundaries
2. Deep-dive into the compression by comparing raw disk sectors with stored data
3. Try Microsoft XPRESS decompression (used in WIM/hibernation files)
4. Test with additional `.mrimg` files to confirm format consistency
5. Build extraction pipeline: mrimg → raw disk image → mounted filesystem
