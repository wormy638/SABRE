<p align="center">
  <img src="assets/sabre-logo.png" alt="SABRE" width="160" />
</p>

# SABRE

**Static Artifact & Binary Rule Engine (`sabre.py`)**

Zero-dependency static triage for air-gapped environments. Point SABRE at raw binaries, archives, or forensic disk images and generate prioritized containment payloads, Suricata rules, and Sigma YAML in one pass.

- **Single file, Python stdlib only:** Runs on Windows, Linux, and macOS (Python 3.8+) with no `pip` installs and no internet access.
- **Read-only binary and image triage:** Parses PE, ELF, and Mach-O headers alongside RAW/dd, E01, qcow2, VHD, VMDK, ISO9660, and standard archives across NTFS, FAT, and ext2/3/4. Never executes extracted files and bounds decompression against zip bombs.
- **Containment and detection out of the box:** Extracts hashes, per-section Shannon entropy, network IOCs, persistence registry keys, and mutexes, then exports RFC JSON, deterministic Suricata rules (SID `9000000+`), and UUIDv5 Sigma YAML.

```bash
# Analyze a directory of samples or a forensic disk image
python sabre.py ./samples -o ./outputs
python sabre.py evidence.E01 -o ./outputs
```

---

## 1. Requirements

* **Python**: 3.8 or newer (uses only the Python Standard Library; no `pip` packages or internet access required).
* **OS**: Windows, Linux, or macOS.

---

## 2. Quick Start

### Step 1: Place Binaries in the Sample Directory
By default, SABRE reads files from the `./samples` directory. If `./samples` does not exist on the first run, the tool will create it automatically:

```bash
python sabre.py
```

Copy the target executables, DLLs, ELF binaries, or raw payloads into `./samples/` and run the tool again:

```bash
python sabre.py
```

### Step 2: Review Generated Artifacts
Artifacts are exported to `./outputs/` (or your custom `--output-dir`) across three subdirectories:

```text
outputs/
├── rfc/
│   └── RFC_<filename>.json        # Change Management containment payload
├── suricata/
│   └── <filename>.rules           # Network IDS rules (HTTP, DNS, TLS SNI, IP)
└── sigma/
    └── <filename>_sigma.yml       # Host SIEM detection rules (Registry & Process)
```

---

## 3. Command-Line Options

```text
usage: sabre [-h] [-o OUTPUT_DIR] [-m MIN_LENGTH] [-r] [--include-private-ips]
             [--demo-fallbacks] [--max-size-mb MAX_SIZE_MB]
             [sample_dir]
```

| Argument / Flag | Default | Description |
| :--- | :--- | :--- |
| `sample_dir` | `samples` | Directory containing sample binaries to analyze. |
| `-o`, `--output-dir` | `outputs` | Base directory for generated RFC, Suricata, and Sigma files. |
| `-m`, `--min-length` | `5` | Minimum printable character length for ASCII and UTF-16LE string extraction. |
| `-r`, `--recursive` | `False` | Recursively scan all subdirectories inside `sample_dir`. |
| `--include-private-ips` | `False` | Include RFC 1918 private IPv4 addresses (e.g., `10.x.x.x`, `192.168.x.x`) for internal lab samples. |
| `--demo-fallbacks` | `False` | Populate mock fallback IOCs when a sample has no embedded indicators (useful for pipeline testing). |
| `--max-size-mb` | `100` | Maximum megabytes per file to scan for strings in memory (full-file hashes are still computed). |
| `--redact-query-values` | `False` | Redact sensitive URL query parameter values (tokens, keys, emails, sessions) in exported RFC payloads. |
| `--image-depth` | `3` | Maximum recursion depth when walking filesystems inside forensic images (default: 3). |
| `--max-image-size-mb` | `4096` | Maximum logical size (MB) of a forensic image to open (default: 4096). |
| `--max-extracted-files` | `5000` | Maximum number of files to extract from a forensic image or archive (default: 5000). |
| `--max-extracted-file-mb` | `100` | Maximum size (MB) per extracted file from an image/archive (default: 100). |

### Common CLI Examples

* **Analyze a custom directory and output to `./output`:**
  ```bash
  python sabre.py ./quarantine -o ./output
  ```
* **Recursively scan nested sample folders including internal lab IPs:**
  ```bash
  python sabre.py ./malware_zoo -r --include-private-ips
  ```
* **Test downstream SIEM/SOAR ingestion using dummy files:**
  ```bash
  python sabre.py ./samples --demo-fallbacks
  ```

---

## 5. Forensic Image Support

SABRE can analyze forensic disk images and archives directly. Point it at an image file (or a directory containing images) and SABRE will auto-detect the format, extract embedded files, and run each through the existing IOC pipeline (PE metadata, entropy, string extraction, RFC/Suricata/Sigma export).

### Supported formats

| Category | Formats | Detection |
|----------|---------|-----------|
| Disk images | RAW/dd, `.img`, `.001` | Magic bytes / size heuristic |
| Expert Witness | `.E01`, `.Ex01` (multi-segment) | `EVF` header magic |
| QEMU | `.qcow2` | `QFI\xfb` magic |
| Virtual Hard Disk | `.vhd` (fixed/dynamic) | `conectix` footer cookie |
| VMDK | `.vmdk` (sparse extent) | `KDMV` magic |
| Archives | `.zip`, `.tar`, `.gz`, `.bz2`, `.xz` | `PK`, `ustar`, `\x1f\x8b`, `BZh`, `\xfd7zXZ` magic |
| ISO9660 | `.iso` | `CD001` at sector 16 |
| Encrypted | LUKS, BitLocker | Detected and reported as unsupported |

### Filesystems inside disk images

SABRE walks the following filesystems inside container images:
- FAT12/16/32
- NTFS (MFT-based, resident and non-resident `$DATA`)
- ext2/3/4 (direct blocks)
- ISO9660

Partition tables (MBR, GPT) are parsed for raw disk images.

### Security boundaries

- All image access is **read-only** — source evidence is never mutated.
- Extracted files are **never executed**.
- Encrypted volumes (LUKS, BitLocker) are **detected and reported as unsupported** — never decrypted.
- Decompression is **bounded** to resist zip-bomb and decompression-bomb attacks.
- Size, file-count, and depth limits are enforced via `--max-image-size-mb`, `--max-extracted-files`, `--max-extracted-file-mb`, and `--image-depth`.

### Examples

```bash
# Analyze a single E01 image
python sabre.py evidence.E01 -o ./output

# Analyze a directory containing mixed images and binaries
python sabre.py ./forensics -r -o ./output

# Limit extraction to prevent resource exhaustion
python sabre.py image.dd --max-extracted-files 100 --max-extracted-file-mb 10
```

Each carved file receives its own RFC/Suricata/Sigma artifacts, named after the extracted file (e.g., `RFC_IOCFILE.TXT.json`).

---

## 6. What SABRE Extracts & Generates

### Static Binary Metadata
* **Cryptographic Hashes**: `MD5`, `SHA-1`, and `SHA-256`.
* **Shannon Entropy**: Calculates whole-file and per-section entropy (`0.0`–`8.0` bits/byte) to flag packed, compressed, or encrypted binaries (`>= 7.2`).
* **Header Inspection**: Identifies Windows `PE32`/`PE32+` (`.exe`/`.dll`), Linux `ELF`, and macOS `Mach-O` formats, including architecture (`x86`, `x64`, `ARM64`), UTC compile timestamps, and PE section breakdown.

### Extracted Indicators (ASCII & UTF-16LE Wide Strings)
* **Network IOCs**: Routable IPv4 addresses, validated C2 domain names (filtering out DLL names, PE section names, and benign OS/CA certificate domains), full HTTP/HTTPS URLs, and URI paths.
* **Host IOCs**: Windows Registry persistence keys (`HKLM`, `HKCU`, `CurrentVersion\Run`, `Services`) and execution mutexes (`Global\`, `Local\`, `BaseNamedObjects\`).

### Exported Intelligence Artifacts
1. **Change Management Payload (`outputs/rfc/RFC_<filename>.json`)**
   * Prioritized (`P1 - Critical` or `P2 - High`) JSON payload containing binary metadata and structured containment directives for EDR hash blocking, firewall/DNS sinkholing, and host registry/mutex threat hunting.
2. **Suricata Network Rules (`outputs/suricata/<filename>.rules`)**
   * Deterministic SIDs (`9000000+`) with hex-escaped content strings covering:
     * `alert http` (`http.uri`)
     * `alert dns` (`dns.query`)
     * `alert tls` (`tls.sni`)
     * `alert ip` (outbound traffic to extracted C2 IPs)
3. **Sigma Host Rules (`outputs/sigma/<filename>_sigma.yml`)**
   * Multi-document YAML with deterministic UUIDv5 rule IDs covering:
     * `registry_event`: Detects modifications to extracted persistence registry keys.
     * `process_creation`: Detects execution via `SHA256`, `SHA1`, `MD5`, or `OriginalFileName`.

---

## 7. Programmatic Usage

You can import `SabreAnalyzer` directly into other Python automation workflows:

```python
from sabre import SabreAnalyzer

analyzer = SabreAnalyzer(
    sample_dir="samples",
    output_base="outputs",
    recursive=True,
)
results = analyzer.run()
for item in results:
    print(item["filename"], item["sha256"], item["c2_domains"])
```