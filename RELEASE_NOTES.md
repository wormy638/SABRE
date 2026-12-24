# SABRE v1.0.0 — Release Notes

**Static Artifact & Binary Rule Engine** — Zero-dependency static triage for air-gapped environments.

## What's New in v1.0.0

### Initial Release

SABRE is a self-contained, single-file Python tool (stdlib only) for rapid static forensic analysis of raw binaries and disk images in air-gapped, read-only environments.

## Features

### Binary Analysis
- Parses Windows PE32/PE32+ (.exe/.dll), Linux ELF, and macOS Mach-O headers
- Extracts architecture (x86, x64, ARM64), UTC compile timestamps, and PE section breakdown
- Computes MD5, SHA-1, SHA-256 hashes and whole-file/per-section Shannon entropy
- Extracts network IOCs (IPs, domains, URLs, URIs) and host IOCs (registry keys, mutexes)
- Filters out DLL names, PE section names, and benign OS/CA certificate domains

### Forensic Image Support
- Auto-detects format via magic bytes (no extension guessing)
- **Disk images:** RAW/dd, .img, .001 (multi-segment)
- **Expert Witness:** .E01 / .Ex01 (multi-segment)
- **QEMU:** .qcow2 (zero + compressed clusters)
- **Virtual Hard Disk:** .vhd (fixed/dynamic)
- **VMDK:** .vmdk (sparse extent)
- **Archives:** .zip, .tar, .gz, .bz2, .xz
- **ISO9660:** .iso
- **Filesystems inside images:** FAT12/16/32, NTFS (MFT-based), ext2/3/4, ISO9660
- **Partition tables:** MBR, GPT
- Encrypted volumes (LUKS, BitLocker) detected and reported as unsupported — never decrypted

### Exported Intelligence Artifacts
- **RFC JSON** — Change Management containment payload (P1/P2 prioritized)
- **Suricata rules** — Deterministic SIDs (9000000+), hex-escaped content strings
- **Sigma YAML** — Multi-document with deterministic UUIDv5 rule IDs

### Security Boundaries
- Read-only by design — source evidence is never mutated
- Extracted files are never executed
- Bounded decompression resists zip-bomb attacks
- Size, file-count, and depth limits via CLI flags

## Usage

```bash
# Analyze a directory of samples
python sabre.py ./samples -o ./outputs

# Analyze a forensic disk image
python sabre.py evidence.E01 -o ./outputs

# Recursively scan with internal lab IPs
python sabre.py ./malware_zoo -r --include-private-ips
```

## Requirements
- Python 3.8+ (Windows, Linux, or macOS)
- No `pip` packages, no internet access required

## Security Audit

A full security audit was performed on this release using the security-audit skill methodology:
- 4 units, 30 files reviewed
- 1 confirmed finding (low severity): ext superblock `log_bs` unvalidated bit-shift — fixed in v1.0.0
- 1 refuted finding: ArchiveImage memory exhaustion — path not reachable from CLI entry point

## Installation

Clone the repository:

```bash
git clone https://github.com/wormy638/SABRE.git
cd SABRE
```

No installation required — run `sabre.py` directly with Python 3.8+.
