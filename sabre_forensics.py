#!/usr/bin/env python3
"""
sabre_forensics.py - Forensic image & archive support for SABRE.

Zero-dependency (stdlib-only) readers for common forensic container and
filesystem formats.  All access is read-only and bounded by size / file /
depth limits to resist zip-bomb and decompression-bomb abuse.

Exposes a uniform ``ImageSource`` adapter (random-access read over a logical
disk) plus filesystem walkers that yield ``(virtual_path, bytes)`` pairs which
SABRE routes through its existing IOC pipeline.

Supported containers:
    RAW/dd, EWF/E01 (multi-segment), VHD (fixed/dynamic), VMDK (sparse),
    QCOW2, ZIP, TAR, gzip, bzip2, xz (single-stream archives)
Supported filesystems:
    FAT12/16/32, NTFS, ext2/3/4, ISO9660
Partition tables:
    MBR, GPT

Design rules (from the SABRE security-audit / PII skill context):
    * Read-only, never mutate source evidence.
    * Never execute extracted content.
    * Detect encryption (LUKS, BitLocker) and report as unsupported.
    * Bounded decompression; respect max_image_size_bytes,
      max_extracted_files, max_extracted_file_bytes, image_depth.
"""

from __future__ import annotations

import bz2
import gzip
import lzma
import os
import struct
import tarfile
import zipfile
import zlib
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Iterator, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SECTOR = 512
ISO_SECTOR = 2048
CHUNK_32K = 32 * 1024  # EWF uncompressed chunk size

# Magic signatures
MAGIC_EWF = b"EVF\x09\x0d\x0a\xff\x00"  # EWF file header (also LVF/E01 variants)
MAGIC_QCOW2 = b"QFI\xfb"
MAGIC_VMDK = b"KDMV"
MAGIC_ZIP = b"PK\x03\x04"
MAGIC_GZIP = b"\x1f\x8b"
MAGIC_BZ2 = b"BZh"
MAGIC_XZ = b"\xfd7zXZ\x00"
MAGIC_LUKS = b"LUKS\xba\xbe"
MAGIC_BITLOCKER = b"-FVE-FS-"
MAGIC_TAR_USTAR = b"ustar"

# VHD disk types (big-endian uint32 @ footer 0x3C)
VHD_FIXED = 2
VHD_DYNAMIC = 3
VHD_DIFFERENCING = 4

# NTFS attribute types
ATTR_STANDARD_INFORMATION = 0x10
ATTR_FILE_NAME = 0x30
ATTR_DATA = 0x80

# ext magic
EXT_MAGIC = 0xEF53


# ---------------------------------------------------------------------------
# Result / error types
# ---------------------------------------------------------------------------

class ImageError(Exception):
    """Raised when an image cannot be opened or read."""


class EncryptedUnsupported(ImageError):
    """Raised for encrypted volumes that SABRE will not decrypt."""


class UnsupportedFormat(ImageError):
    """Raised when a format is detected but not implemented."""


# ---------------------------------------------------------------------------
# Uniform read interface
# ---------------------------------------------------------------------------

class ImageSource(ABC):
    """Read-only random-access view over a logical disk image."""

    @abstractmethod
    def size(self) -> int:
        """Logical size of the disk in bytes."""

    @abstractmethod
    def read(self, offset: int, length: int) -> bytes:
        """Read ``length`` bytes at ``offset`` (may return fewer at EOF)."""

    @abstractmethod
    def close(self) -> None:
        """Release any held resources."""

    def read_exact(self, offset: int, length: int) -> bytes:
        data = self.read(offset, length)
        if len(data) < length:
            raise ImageError(f"Short read at offset {offset}: wanted {length}, got {len(data)}")
        return data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# ---------------------------------------------------------------------------
# Format detection
# ---------------------------------------------------------------------------

def detect_image_format(path: Path) -> str:
    """Detect container/archive/encrypted format by magic bytes.

    Returns one of: ``raw``, ``ewf``, ``qcow2``, ``vhd``, ``vmdk``,
    ``zip``, ``tar``, ``gzip``, ``bzip2``, ``xz``, ``iso9660``,
    ``encrypted_unsupported``, ``unsupported``.
    """
    try:
        with open(path, "rb") as f:
            head = f.read(512)
    except OSError:
        return "unsupported"

    if not head:
        return "unsupported"

    # EWF / E01
    if head[:8] == MAGIC_EWF[:8] or head[:5] in (b"E01", b"LVF"):
        return "ewf"

    # QCOW2
    if head[:4] == MAGIC_QCOW2:
        return "qcow2"

    # VMDK sparse (KDMV cookie)
    if head[:4] == MAGIC_VMDK:
        return "vmdk"

    # ZIP
    if head[:4] == MAGIC_ZIP:
        return "zip"

    # gzip
    if head[:2] == MAGIC_GZIP:
        return "gzip"

    # bzip2
    if head[:3] == MAGIC_BZ2:
        return "bzip2"

    # xz
    if head[:6] == MAGIC_XZ:
        return "xz"

    # ISO9660: PVD at sector 16 (offset 0x8000), magic "CD001" at +1
    if len(head) >= 0x8007 and head[0x8001:0x8006] == b"CD001":
        return "iso9660"

    # VHD: footer is the last 512 bytes; cookie "conectix". Check both
    # the end of the file and (for some layouts) the start.
    if head[:8] == b"conectix":
        return "vhd"

    # LUKS
    if head[:6] == MAGIC_LUKS:
        return "encrypted_unsupported"

    # BitLocker: "-FVE-FS-" at offset 3
    if len(head) >= 11 and head[3:11] == MAGIC_BITLOCKER:
        return "encrypted_unsupported"

    # TAR: "ustar" magic at offset 257
    if len(head) >= 262 and head[257:262] == MAGIC_TAR_USTAR:
        return "tar"

    # AFF4/AFF: detect by common magic, report unsupported
    if head[:4] in (b"AFFL", b"AFF4") or b"aff4" in head[:64].lower():
        return "unsupported"

    # Large file with no recognized magic -> treat as raw disk image
    try:
        fsize = path.stat().st_size
    except OSError:
        fsize = 0
    if fsize > 4096:
        return "raw"

    return "unsupported"


# ---------------------------------------------------------------------------
# RAW image
# ---------------------------------------------------------------------------

class RawImage(ImageSource):
    """Passthrough over a regular file (raw / dd / .img)."""

    def __init__(self, path: Path):
        self._path = path
        self._fh = open(path, "rb")
        self._fh.seek(0, os.SEEK_END)
        self._size = self._fh.tell()
        self._fh.seek(0)

    def size(self) -> int:
        return self._size

    def read(self, offset: int, length: int) -> bytes:
        self._fh.seek(offset)
        return self._fh.read(length)

    def close(self) -> None:
        self._fh.close()


# ---------------------------------------------------------------------------
# EWF / E01
# ---------------------------------------------------------------------------

class EwfImage(ImageSource):
    """Read-only EWF (Expert Witness Format) reader.

    Parses the file header, volume section, and chunk table, then zlib
    decompresses chunks on demand.  Multi-segment (.E01/.E02) images are
    resolved by base offset.
    """

    def __init__(self, path: Path, max_size: int):
        self._path = path
        self._base_dir = path.parent
        self._seg_num = self._segment_number(path.name)
        self._fh = open(path, "rb")
        self._parse_header()
        self._parse_volume()
        self._parse_table(max_size)
        self._size = self._sectors * self._bytes_per_sector
        self._chunk_cache: dict = {}

    # -- parsing -----------------------------------------------------------

    @staticmethod
    def _segment_number(name: str) -> int:
        """Extract segment number from E01/E02/Ex01 filename, else 0."""
        stem = Path(name).stem
        for suffix in (".E01", ".E02", ".Ex01", ".e01", ".ex01"):
            if stem.upper().endswith(suffix):
                digits = stem[: -len(suffix)]
                try:
                    return int(digits[-3:]) if digits else 0
                except ValueError:
                    return 0
        return 0

    def _parse_header(self) -> None:
        hdr = self._fh.read(16)
        if len(hdr) < 16 or hdr[:8] != MAGIC_EWF[:8]:
            raise ImageError("Not a valid EWF file (bad header magic)")
        self._version = hdr[8]
        self._seg_from_header = struct.unpack_from("<H", hdr, 9)[0]

    def _parse_volume(self) -> None:
        vol = self._fh.read(76)
        if len(vol) < 76:
            raise ImageError("Truncated EWF volume section")
        self._media_type = vol[0]
        self._amount_of_chunks = struct.unpack_from("<I", vol, 4)[0]
        self._sectors_per_chunk = struct.unpack_from("<I", vol, 8)[0]
        self._bytes_per_sector = struct.unpack_from("<I", vol, 12)[0]
        self._sectors = struct.unpack_from("<Q", vol, 16)[0]

    def _parse_table(self, max_size: int) -> None:
        table_start = 16 + 76
        self._fh.seek(table_start)
        table_hdr = self._fh.read(24)
        if len(table_hdr) < 24:
            raise ImageError("Truncated EWF table header")
        table_amount = struct.unpack_from("<I", table_hdr, 0)[0]
        offset_count = min(table_amount, self._amount_of_chunks)
        raw = self._fh.read(offset_count * 4)
        if len(raw) < offset_count * 4:
            raise ImageError("Truncated EWF chunk offset table")
        self._chunk_offsets: list = []
        for i in range(offset_count):
            val = struct.unpack_from("<I", raw, i * 4)[0]
            self._chunk_offsets.append(val & 0x7FFFFFFF)

        logical = self._sectors * self._bytes_per_sector
        if logical > max_size:
            raise ImageError(
                f"EWF logical size {logical:,} exceeds max_image_size {max_size:,}"
            )

    # -- ImageSource -------------------------------------------------------

    def size(self) -> int:
        return self._size

    def read(self, offset: int, length: int) -> bytes:
        if offset >= self._size:
            return b""
        length = min(length, self._size - offset)
        out = bytearray()
        remaining = length
        cur = offset
        while remaining > 0:
            vsec = cur // self._bytes_per_sector
            voff = cur % self._bytes_per_sector
            chunk_idx = vsec // self._sectors_per_chunk
            if chunk_idx >= len(self._chunk_offsets):
                take = min(remaining, self._size - cur)
                out.extend(b"\x00" * take)
                cur += take
                remaining -= take
                continue
            cstart = self._chunk_offsets[chunk_idx]
            if cstart == 0:
                take = min(remaining, self._sectors_per_chunk * self._bytes_per_sector - voff)
                out.extend(b"\x00" * take)
                cur += take
                remaining -= take
                continue
            data = self._decompress_chunk(chunk_idx, cstart)
            cvoff = (vsec % self._sectors_per_chunk) * self._bytes_per_sector + voff
            avail = len(data) - cvoff
            if avail <= 0:
                # Decompressed chunk shorter than expected; zero-fill the rest
                take = min(remaining, self._sectors_per_chunk * self._bytes_per_sector - voff)
                out.extend(b"\x00" * take)
                cur += take
                remaining -= take
                continue
            take = min(remaining, avail)
            out.extend(data[cvoff : cvoff + take])
            cur += take
            remaining -= take
        return bytes(out)

    def _decompress_chunk(self, idx: int, file_offset: int) -> bytes:
        if idx in self._chunk_cache:
            return self._chunk_cache[idx]
        raw = self._read_segment(file_offset, CHUNK_32K * 2)
        try:
            dobj = zlib.decompressobj()
            plain = dobj.decompress(raw, CHUNK_32K + 65536)
            plain += dobj.flush()
        except zlib.error:
            plain = raw[:CHUNK_32K]
        if len(plain) > CHUNK_32K:
            plain = plain[:CHUNK_32K]
        self._chunk_cache[idx] = plain
        if len(self._chunk_cache) > 64:
            self._chunk_cache.pop(next(iter(self._chunk_cache)))
        return plain

    def _read_segment(self, offset: int, length: int) -> bytes:
        data = bytearray()
        remaining = length
        cur_off = offset
        seg = self._seg_num
        while remaining > 0:
            self._fh.seek(cur_off)
            chunk = self._fh.read(remaining)
            if not chunk:
                seg += 1
                nxt = self._next_segment_path(seg)
                if not nxt.exists():
                    break
                self._fh.close()
                self._fh = open(nxt, "rb")
                cur_off = 0
                continue
            data.extend(chunk)
            cur_off += len(chunk)
            remaining -= len(chunk)
        return bytes(data)

    def _next_segment_path(self, seg: int) -> Path:
        stem = self._path.stem
        for suffix in (".E01", ".E02", ".Ex01", ".e01", ".ex01"):
            if stem.upper().endswith(suffix):
                base = stem[: -len(suffix)]
                return self._base_dir / f"{base}.{seg:03d}"
        return self._base_dir / f"{stem}.{seg:03d}"

    def close(self) -> None:
        try:
            self._fh.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# QCOW2
# ---------------------------------------------------------------------------

class Qcow2Image(ImageSource):
    """Read-only QCOW2 reader (supports zero and compressed clusters)."""

    def __init__(self, path: Path, max_size: int):
        self._path = path
        self._fh = open(path, "rb")
        hdr = self._fh.read(72)
        if len(hdr) < 72 or hdr[:4] != MAGIC_QCOW2:
            raise ImageError("Not a valid QCOW2 file")
        (
            self._version,
            _backing_off,
            self._cluster_bits,
            self._size,
            _crypt,
            self._l1_size,
            self._l1_off,
            _refcount_off,
            _refcount_clusters,
            _snaps,
            _snaps_off,
        ) = struct.unpack_from(">QIIQIIQIIIQ", hdr, 0)
        if self._version not in (2, 3):
            raise ImageError(f"Unsupported QCOW2 version {self._version}")
        if self._size > max_size:
            raise ImageError(f"QCOW2 size {self._size:,} exceeds max_image_size {max_size:,}")
        self._cluster_size = 1 << self._cluster_bits
        self._l2_entries = self._cluster_size // 8
        self._csize_shift = 62 - (self._cluster_bits - 8)
        self._csize_mask = (1 << (self._cluster_bits - 8)) - 1
        self._offset_mask = (1 << self._csize_shift) - 1
        self._l1 = self._read_table(self._l1_off, self._l1_size, "L1")

    def _read_table(self, off: int, count: int, name: str) -> list:
        self._fh.seek(off)
        raw = self._fh.read(count * 8)
        if len(raw) < count * 8:
            raise ImageError(f"Truncated {name} table")
        return list(struct.unpack(f">{count}Q", raw))

    def _resolve_cluster(self, vsec: int):
        l1_idx = vsec // self._l2_entries
        if l1_idx >= len(self._l1):
            return None
        l2_off = self._l1[l1_idx]
        if l2_off & 1:
            return None
        l2 = self._read_table(l2_off & ~1, self._l2_entries, "L2")
        l2_idx = vsec % self._l2_entries
        entry = l2[l2_idx]
        if entry == 0:
            return None
        if entry & 1:
            return None
        if entry & (1 << 62):
            host = entry & self._offset_mask
            csectors = ((entry >> self._csize_shift) & self._csize_mask) + 1
            return host, True, csectors
        host = entry & ~(3)
        return host, False, 0

    def size(self) -> int:
        return self._size

    def read(self, offset: int, length: int) -> bytes:
        if offset >= self._size:
            return b""
        length = min(length, self._size - offset)
        out = bytearray()
        remaining = length
        cur = offset
        while remaining > 0:
            vsec = cur // SECTOR
            voff = cur % SECTOR
            resolved = self._resolve_cluster(vsec)
            if resolved is None:
                take = min(remaining, SECTOR - voff)
                out.extend(b"\x00" * take)
                cur += take
                remaining -= take
                continue
            host, is_comp, csectors = resolved
            if is_comp:
                raw = self._read_bounded(host, csectors * SECTOR)
                try:
                    dobj = zlib.decompressobj()
                    plain = dobj.decompress(raw, self._cluster_size + 65536)
                    plain += dobj.flush()
                except zlib.error:
                    plain = raw[: self._cluster_size]
                if len(plain) > self._cluster_size:
                    plain = plain[: self._cluster_size]
            else:
                plain = self._read_bounded(host, self._cluster_size)
            cvoff = voff
            avail = len(plain) - cvoff
            if avail <= 0:
                take = min(remaining, self._cluster_size - cvoff)
                out.extend(b"\x00" * take)
                cur += take
                remaining -= take
                continue
            take = min(remaining, avail)
            out.extend(plain[cvoff : cvoff + take])
            cur += take
            remaining -= take
        return bytes(out)

    def _read_bounded(self, offset: int, length: int) -> bytes:
        self._fh.seek(offset)
        return self._fh.read(length)

    def close(self) -> None:
        try:
            self._fh.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# VHD
# ---------------------------------------------------------------------------

class VhdImage(ImageSource):
    """Read-only VHD reader (fixed and dynamic; differencing reported unsupported)."""

    def __init__(self, path: Path, max_size: int):
        self._path = path
        self._fh = open(path, "rb")
        self._fh.seek(-512, os.SEEK_END)
        footer = self._fh.read(512)
        if len(footer) < 512 or footer[0:8] != b"conectix":
            raise ImageError("Not a valid VHD file (bad footer cookie)")
        self._data_offset = struct.unpack_from(">Q", footer, 0x10)[0]
        self._disk_type = struct.unpack_from(">I", footer, 0x3C)[0]
        self._cur_size = struct.unpack_from(">Q", footer, 0x30)[0]
        if self._cur_size > max_size:
            raise ImageError(f"VHD size {self._cur_size:,} exceeds max_image_size {max_size:,}")
        self._size = self._cur_size
        self._bat: list = []
        self._block_size = 0
        self._bitmap_secs = 0
        if self._disk_type == VHD_DYNAMIC:
            self._parse_dynamic_header()
        elif self._disk_type == VHD_DIFFERENCING:
            raise UnsupportedFormat("VHD differencing disks require a parent image")
        elif self._disk_type != VHD_FIXED:
            raise UnsupportedFormat(f"Unsupported VHD disk type {self._disk_type}")

    def _parse_dynamic_header(self) -> None:
        self._fh.seek(self._data_offset)
        dh = self._fh.read(1024)
        if len(dh) < 1024 or dh[0:8] != b"cxsparse":
            raise ImageError("Invalid VHD dynamic header")
        self._bat_off = struct.unpack_from(">I", dh, 0x10)[0]
        self._block_size = struct.unpack_from(">I", dh, 0x20)[0]
        max_entries = struct.unpack_from(">I", dh, 0x1C)[0]
        self._bitmap_secs = (self._block_size // SECTOR + 7) // 8
        self._bitmap_secs = (self._bitmap_secs + SECTOR - 1) // SECTOR * SECTOR // SECTOR
        self._bat = self._read_bat(self._bat_off * SECTOR, max_entries)

    def _read_bat(self, off: int, count: int) -> list:
        self._fh.seek(off)
        raw = self._fh.read(count * 4)
        if len(raw) < count * 4:
            raise ImageError("Truncated VHD BAT")
        return list(struct.unpack(f">{count}I", raw))

    def size(self) -> int:
        return self._size

    def read(self, offset: int, length: int) -> bytes:
        if offset >= self._size:
            return b""
        length = min(length, self._size - offset)
        if self._disk_type == VHD_FIXED:
            self._fh.seek(offset)
            return self._fh.read(length)
        out = bytearray()
        remaining = length
        cur = offset
        while remaining > 0:
            bnum = cur // self._block_size
            boff = cur % self._block_size
            if bnum >= len(self._bat) or self._bat[bnum] == 0xFFFFFFFF:
                take = min(remaining, self._block_size - boff)
                out.extend(b"\x00" * take)
                cur += take
                remaining -= take
                continue
            block_start = self._bat[bnum] * SECTOR
            bdata_off = block_start + self._bitmap_secs * SECTOR
            bvoff = boff
            take = min(remaining, self._block_size - bvoff)
            self._fh.seek(bdata_off + bvoff)
            out.extend(self._fh.read(take))
            cur += take
            remaining -= take
        return bytes(out)

    def close(self) -> None:
        try:
            self._fh.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# VMDK (sparse extent)
# ---------------------------------------------------------------------------

class VmdkImage(ImageSource):
    """Read-only VMDK sparse-extent reader (KDMV cookie)."""

    def __init__(self, path: Path, max_size: int):
        self._path = path
        self._fh = open(path, "rb")
        hdr = self._fh.read(512)
        if len(hdr) < 512 or hdr[0:4] != MAGIC_VMDK:
            raise ImageError("Not a valid VMDK sparse image")
        self._capacity_sectors = struct.unpack_from("<Q", hdr, 0x08)[0]
        self._grain_size_sectors = struct.unpack_from("<Q", hdr, 0x10)[0]
        self._desc_offset = struct.unpack_from("<I", hdr, 0x18)[0]
        self._desc_size = struct.unpack_from("<I", hdr, 0x20)[0]
        self._num_gtes_per_gt = struct.unpack_from("<I", hdr, 0x28)[0]
        self._rgd_offset = struct.unpack_from("<I", hdr, 0x2C)[0]
        self._gd_offset = struct.unpack_from("<I", hdr, 0x34)[0]
        self._size = self._capacity_sectors * SECTOR
        if self._size > max_size:
            raise ImageError(f"VMDK size {self._size:,} exceeds max_image_size {max_size:,}")
        self._grain_size_bytes = self._grain_size_sectors * SECTOR
        self._gds = self._read_gd()

    def _read_gd(self) -> list:
        self._fh.seek(self._gd_offset * SECTOR)
        entries = (self._capacity_sectors + self._num_gtes_per_gt * self._grain_size_sectors - 1) // (
            self._num_gtes_per_gt * self._grain_size_sectors
        )
        raw = self._fh.read(entries * 4)
        return list(struct.unpack(f"<{len(raw)//4}I", raw))

    def size(self) -> int:
        return self._size

    def read(self, offset: int, length: int) -> bytes:
        if offset >= self._size:
            return b""
        length = min(length, self._size - offset)
        out = bytearray()
        remaining = length
        cur = offset
        while remaining > 0:
            vsec = cur // SECTOR
            voff = cur % SECTOR
            gd_idx = vsec // (self._num_gtes_per_gt * self._grain_size_sectors)
            gt_idx = (vsec // self._grain_size_sectors) % self._num_gtes_per_gt
            if gd_idx >= len(self._gds) or self._gds[gd_idx] == 0:
                take = min(remaining, self._grain_size_bytes - voff)
                out.extend(b"\x00" * take)
                cur += take
                remaining -= take
                continue
            gt_off = self._gds[gd_idx] * SECTOR
            self._fh.seek(gt_off + gt_idx * 4)
            raw = self._fh.read(4)
            if len(raw) < 4:
                take = min(remaining, self._grain_size_bytes - voff)
                out.extend(b"\x00" * take)
                cur += take
                remaining -= take
                continue
            gte = struct.unpack("<I", raw)[0]
            if gte == 0:
                take = min(remaining, self._grain_size_bytes - voff)
                out.extend(b"\x00" * take)
                cur += take
                remaining -= take
                continue
            data_off = gte * SECTOR + (vsec % self._grain_size_sectors) * SECTOR + voff
            take = min(remaining, self._grain_size_bytes - voff)
            self._fh.seek(data_off)
            out.extend(self._fh.read(take))
            cur += take
            remaining -= take
        return bytes(out)

    def close(self) -> None:
        try:
            self._fh.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Archives (ZIP, TAR, gzip, bzip2, xz)
# ---------------------------------------------------------------------------

class ArchiveImage(ImageSource):
    """Read-only archive presented as a contiguous logical disk."""

    def __init__(self, path: Path, fmt: str, max_file_bytes: int):
        self._path = path
        self._fmt = fmt
        self._members: list = []
        self._load(max_file_bytes)
        self._buf = b"".join(m[1] for m in self._members)
        self._size = len(self._buf)

    def _load(self, max_file_bytes: int) -> None:
        if self._fmt == "zip":
            with zipfile.ZipFile(self._path) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    if info.file_size > max_file_bytes:
                        continue
                    self._members.append((info.filename, zf.read(info)))
        elif self._fmt == "tar":
            with tarfile.open(self._path, "r:*") as tf:
                for m in tf:
                    if not m.isfile():
                        continue
                    if m.size > max_file_bytes:
                        continue
                    f = tf.extractfile(m)
                    if f is None:
                        continue
                    self._members.append((m.name, f.read()))
        elif self._fmt in ("gzip", "bzip2", "xz"):
            opener = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}[self._fmt]
            with opener(self._path, "rb") as f:
                data = f.read(max_file_bytes + 1)
            if len(data) > max_file_bytes:
                data = data[:max_file_bytes]
            self._members.append((self._path.name, data))

    def size(self) -> int:
        return self._size

    def read(self, offset: int, length: int) -> bytes:
        return self._buf[offset : offset + length]

    def close(self) -> None:
        pass


def iter_archive_members(path: Path, fmt: str, max_file_bytes: int, max_files: int) -> Iterator[Tuple[str, bytes]]:
    """Yield ``(name, bytes)`` for each archive member, bounded by count/size."""
    count = 0
    if fmt == "zip":
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if count >= max_files:
                    return
                if info.is_dir():
                    continue
                if info.file_size > max_file_bytes:
                    continue
                yield info.filename, zf.read(info)
                count += 1
    elif fmt == "tar":
        with tarfile.open(path, "r:*") as tf:
            for m in tf:
                if count >= max_files:
                    return
                if not m.isfile():
                    continue
                if m.size > max_file_bytes:
                    continue
                f = tf.extractfile(m)
                if f is None:
                    continue
                yield m.name, f.read()
                count += 1
    elif fmt in ("gzip", "bzip2", "xz"):
        opener = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}[fmt]
        with opener(path, "rb") as f:
            data = f.read(max_file_bytes + 1)
        if len(data) > max_file_bytes:
            data = data[:max_file_bytes]
        yield path.name, data
        count += 1


# ---------------------------------------------------------------------------
# Partition tables
# ---------------------------------------------------------------------------

class Partition:
    __slots__ = ("index", "type", "start_sector", "size_sectors", "bootable")

    def __init__(self, index, type, start_sector, size_sectors, bootable=False):
        self.index = index
        self.type = type
        self.start_sector = start_sector
        self.size_sectors = size_sectors
        self.bootable = bootable


def parse_mbr(image: ImageSource) -> List[Partition]:
    """Parse MBR partition table (4 entries @ 0x1BE, signature 0x55AA @ 0x1FE)."""
    parts: List[Partition] = []
    mbr = image.read(0, SECTOR)
    if len(mbr) < SECTOR or mbr[0x1FE:0x200] != b"\x55\xAA":
        return parts
    for i in range(4):
        off = 0x1BE + i * 16
        entry = mbr[off : off + 16]
        if len(entry) < 16:
            break
        bootable = entry[0] == 0x80
        ptype = entry[4]
        start = struct.unpack_from("<I", entry, 8)[0]
        size = struct.unpack_from("<I", entry, 12)[0]
        if ptype == 0 and size == 0:
            continue
        parts.append(Partition(i + 1, f"0x{ptype:02x}", start, size, bootable))
    return parts


def parse_gpt(image: ImageSource) -> List[Partition]:
    """Parse GPT (header 'EFI PART' @ LBA1, 128 entries x 128 bytes)."""
    parts: List[Partition] = []
    hdr = image.read(SECTOR, SECTOR)
    if len(hdr) < SECTOR or hdr[0:8] != b"EFI PART":
        return parts
    entry_start = struct.unpack_from("<I", hdr, 0x50)[0] * SECTOR
    num_entries = struct.unpack_from("<I", hdr, 0x58)[0]
    entry_size = struct.unpack_from("<I", hdr, 0x5C)[0]
    raw = image.read(entry_start, num_entries * entry_size)
    for i in range(num_entries):
        e = raw[i * entry_size : (i + 1) * entry_size]
        if len(e) < entry_size:
            break
        first_lba = struct.unpack_from("<Q", e, 0x20)[0]
        last_lba = struct.unpack_from("<Q", e, 0x28)[0]
        if first_lba == 0 and last_lba == 0:
            continue
        parts.append(Partition(i + 1, "gpt", first_lba, last_lba - first_lba + 1))
    return parts


# ---------------------------------------------------------------------------
# Filesystem walkers (yield virtual_path, bytes)
# ---------------------------------------------------------------------------

def iter_fat(image: ImageSource, max_files: int, max_file_bytes: int) -> Iterator[Tuple[str, bytes]]:
    """Walk FAT12/16/32 filesystem."""
    boot = image.read(0, SECTOR)
    if len(boot) < 90:
        return
    bps = struct.unpack_from("<H", boot, 0x0B)[0] or SECTOR
    spc = boot[0x0D]
    rsvd = struct.unpack_from("<H", boot, 0x0E)[0]
    nfats = boot[0x10]
    root_entries = struct.unpack_from("<H", boot, 0x11)[0]
    tot16 = struct.unpack_from("<H", boot, 0x13)[0]
    fat16 = struct.unpack_from("<H", boot, 0x16)[0]
    tot32 = struct.unpack_from("<I", boot, 0x20)[0]
    fat32 = struct.unpack_from("<I", boot, 0x24)[0]
    root_cluster = struct.unpack_from("<I", boot, 0x2C)[0]

    total_sectors = tot32 if tot32 else tot16
    fat_size = fat32 if fat32 else fat16
    fat_start = rsvd * bps
    root_dir_offset = (rsvd + nfats * fat_size) * bps
    root_dir_sectors = ((root_entries * 32) + bps - 1) // bps
    data_start = root_dir_offset + root_dir_sectors * bps

    data_sectors = total_sectors - (rsvd + nfats * fat_size)
    cluster_count = data_sectors // spc if spc else 0
    fat_type = 12 if cluster_count < 4085 else (16 if cluster_count < 65525 else 32)

    def cluster_offset(cluster: int) -> int:
        if fat_type == 32 and cluster < 2:
            cluster = root_cluster
        return data_start + (cluster - 2) * spc * bps

    def fat_entry(cluster: int) -> int:
        if fat_type == 12:
            byte_off = fat_start + cluster + cluster // 2
            pair = image.read(byte_off, 2)
            if len(pair) < 2:
                return 0xFFF
            v = struct.unpack("<H", pair)[0]
            return v & 0xFFF if cluster % 2 == 0 else v >> 4
        elif fat_type == 16:
            byte_off = fat_start + cluster * 2
            pair = image.read(byte_off, 2)
            if len(pair) < 2:
                return 0xFFFF
            return struct.unpack("<H", pair)[0] & 0xFFFF
        else:
            byte_off = fat_start + cluster * 4
            pair = image.read(byte_off, 4)
            if len(pair) < 4:
                return 0x0FFFFFFF
            return struct.unpack("<I", pair)[0] & 0x0FFFFFFF

    count = [0]

    def walk_dir(cluster: int, path: str):
        if count[0] >= max_files:
            return
        coff = cluster_offset(cluster)
        size = spc * bps
        data = image.read(coff, size)
        i = 0
        while i + 32 <= len(data):
            entry = data[i : i + 32]
            if entry[0] == 0x00:
                break
            if entry[0] == 0xE5:
                i += 32
                continue
            attrs = entry[0x0B]
            if attrs & 0x08:
                i += 32
                continue
            name = entry[0:8].decode("ascii", errors="replace").strip()
            ext = entry[8:11].decode("ascii", errors="replace").strip()
            lfn_cluster = struct.unpack_from("<H", entry, 0x14)[0]
            cluster_lo = struct.unpack_from("<H", entry, 0x1A)[0]
            cl = (lfn_cluster << 16) | cluster_lo
            fsize = struct.unpack_from("<I", entry, 0x1C)[0]
            full = f"{path}/{name}.{ext}" if ext else f"{path}/{name}"
            if attrs & 0x10:
                if name in (".", ".."):
                    i += 32
                    continue
                if cl >= 2:
                    yield from walk_dir(cl, full)
            else:
                if count[0] >= max_files:
                    return
                fdata = image.read(cluster_offset(cl), fsize) if cl >= 2 else b""
                yield full, fdata[:max_file_bytes]
                count[0] += 1
            i += 32

    if fat_type != 32:
        root_data = image.read(root_dir_offset, root_dir_sectors * bps)
        i = 0
        while i + 32 <= len(root_data) and count[0] < max_files:
            entry = root_data[i : i + 32]
            if entry[0] == 0x00:
                break
            if entry[0] == 0xE5:
                i += 32
                continue
            attrs = entry[0x0B]
            if attrs & 0x08:
                i += 32
                continue
            name = entry[0:8].decode("ascii", errors="replace").strip()
            ext = entry[8:11].decode("ascii", errors="replace").strip()
            cl = struct.unpack_from("<H", entry, 0x1A)[0]
            fsize = struct.unpack_from("<I", entry, 0x1C)[0]
            full = f"/{name}.{ext}" if ext else f"/{name}"
            if attrs & 0x10:
                if cl >= 2:
                    yield from walk_dir(cl, full)
            else:
                if count[0] >= max_files:
                    return
                fdata = image.read(cluster_offset(cl), fsize) if cl >= 2 else b""
                yield full, fdata[:max_file_bytes]
                count[0] += 1
            i += 32
    else:
        yield from walk_dir(root_cluster, "")


def iter_ntfs(image: ImageSource, max_files: int, max_file_bytes: int) -> Iterator[Tuple[str, bytes]]:
    """Walk NTFS filesystem (MFT-based, resident and non-resident $DATA)."""
    boot = image.read(0, SECTOR)
    if len(boot) < 0x40:
        return
    bps = struct.unpack_from("<H", boot, 0x0B)[0] or SECTOR
    spc = boot[0x0D]
    mft_lcn = struct.unpack_from("<Q", boot, 0x30)[0]
    cpmr = boot[0x40]
    if cpmr & 0x80:
        cpmr = -((~cpmr + 1) & 0xFF)
    mft_record_size = bps * (1 << cpmr) if cpmr > 0 else (1 << (-cpmr))
    cluster_bytes = bps * spc
    mft_offset = mft_lcn * cluster_bytes

    count = [0]

    def read_mft_record(index: int) -> bytes:
        return image.read(mft_offset + index * mft_record_size, mft_record_size)

    def parse_attrs(record: bytes):
        attrs = []
        off = struct.unpack_from("<H", record, 0x14)[0]
        while off < len(record):
            if off + 4 > len(record):
                break
            atype = struct.unpack_from("<I", record, off)[0]
            if atype == 0xFFFFFFFF:
                break
            alen = struct.unpack_from("<I", record, off + 4)[0]
            if alen == 0:
                break
            nonres = record[off + 0x08]
            if nonres == 0:
                vlen = struct.unpack_from("<I", record, off + 0x10)[0]
                voff = struct.unpack_from("<H", record, off + 0x14)[0]
                val = record[off + voff : off + voff + vlen]
                attrs.append((atype, val))
            else:
                dstart = struct.unpack_from("<I", record, off + 0x20)[0]
                rsize = struct.unpack_from("<Q", record, off + 0x30)[0]
                runs_off = off + dstart
                runs = record[runs_off : off + alen]
                extents = _decode_data_runs(runs, cluster_bytes)
                attrs.append((atype, extents, rsize))
            off += alen
        return attrs

    def _decode_data_runs(runs: bytes, cluster_bytes: int):
        extents = []
        pos = 0
        lcn = 0
        while pos < len(runs):
            header = runs[pos]
            if header == 0:
                break
            off_size = header & 0x0F
            len_size = (header >> 4) & 0x0F
            pos += 1
            if pos + len_size + off_size > len(runs):
                break
            run_len = int.from_bytes(runs[pos : pos + len_size], "little")
            pos += len_size
            run_off = int.from_bytes(runs[pos : pos + off_size], "little", signed=True)
            pos += off_size
            lcn += run_off
            if lcn < 0:
                continue
            extents.append((lcn * cluster_bytes, run_len * cluster_bytes))
        return extents

    def build_name(record: bytes) -> str:
        for atype, val in parse_attrs(record):
            if atype == ATTR_FILE_NAME and isinstance(val, bytes):
                if len(val) >= 66:
                    name_len = val[64]
                    return val[66 : 66 + name_len].decode("utf-16le", errors="replace")
        return ""

    def process_record(index: int, path: str):
        if count[0] >= max_files:
            return
        record = read_mft_record(index)
        if len(record) < 4 or record[0:4] != b"FILE":
            return
        flags = struct.unpack_from("<H", record, 0x16)[0]
        in_use = flags & 0x01
        is_dir = flags & 0x02
        if not in_use:
            return
        name = build_name(record) or f"mft{index}"
        full = f"{path}/{name}" if path else f"/{name}"
        for atype, val in parse_attrs(record):
            if count[0] >= max_files:
                return
            if atype != ATTR_DATA:
                continue
            if isinstance(val, bytes):
                if count[0] >= max_files:
                    return
                yield full, val[:max_file_bytes]
                count[0] += 1
            else:
                extents, rsize = val
                remaining = rsize
                for (foff, flen) in extents:
                    if count[0] >= max_files:
                        return
                    take = min(remaining, flen)
                    data = image.read(foff, take)
                    yield full, data[:max_file_bytes]
                    count[0] += 1
                    remaining -= take
                    if remaining <= 0:
                        break

    # Scan MFT records sequentially (forensic approach: directories may not
    # be fully indexed, so scan all records for files with $DATA attributes).
    mft_record_count = min(1024, image.size() // mft_record_size)
    for idx in range(mft_record_count):
        if count[0] >= max_files:
            return
        yield from process_record(idx, "")


def iter_ext(image: ImageSource, max_files: int, max_file_bytes: int) -> Iterator[Tuple[str, bytes]]:
    """Walk ext2/3/4 filesystem (minimal: direct blocks only)."""
    sb = image.read(1024, 1024)
    if len(sb) < 0x5C or struct.unpack_from("<H", sb, 0x38)[0] != EXT_MAGIC:
        return
    log_bs = struct.unpack_from("<I", sb, 0x18)[0]
    # Validate log_bs against an allowlist before the bit-shift to prevent
    # computational amplification from an attacker-chosen superblock value.
    if log_bs not in (0, 1, 2):
        return
    block_size = 1024 << log_bs
    blocks_per_group = struct.unpack_from("<I", sb, 0x20)[0]
    inodes_per_group = struct.unpack_from("<I", sb, 0x28)[0]
    inode_size = struct.unpack_from("<H", sb, 0x58)[0] or 128
    first_data_block = struct.unpack_from("<I", sb, 0x14)[0]

    gd_block = first_data_block + 1 if block_size == 1024 else first_data_block
    gd_off = gd_block * block_size
    gd = image.read(gd_off, block_size)
    bg_inode_table = struct.unpack_from("<I", gd, 0x08)[0]
    inode_table_off = bg_inode_table * block_size

    count = [0]

    def read_inode(index: int) -> bytes:
        return image.read(inode_table_off + (index - 1) * inode_size, inode_size)

    def read_block(block: int, length: int) -> bytes:
        return image.read(block * block_size, length)

    def process_inode(index: int, path: str):
        if count[0] >= max_files:
            return
        ino = read_inode(index)
        if len(ino) < 0x2C:
            return
        mode = struct.unpack_from("<H", ino, 0x00)[0]
        size = struct.unpack_from("<I", ino, 0x04)[0]
        is_dir = (mode & 0xF000) == 0x4000
        name = f"ino{index}"
        full = f"{path}/{name}" if path else f"/{name}"
        if not is_dir:
            if count[0] >= max_files:
                return
            take = min(size, max_file_bytes)
            data = bytearray()
            for i in range(12):
                if take <= 0:
                    break
                blk = struct.unpack_from("<I", ino, 0x28 + i * 4)[0]
                if blk == 0:
                    continue
                chunk = read_block(blk, take)
                data.extend(chunk)
                take -= len(chunk)
            yield full, bytes(data)[:max_file_bytes]
            count[0] += 1
        else:
            for i in range(12):
                if count[0] >= max_files:
                    return
                blk = struct.unpack_from("<I", ino, 0x28 + i * 4)[0]
                if blk == 0:
                    continue
                dblock = read_block(blk, block_size)
                pos = 0
                while pos + 8 <= len(dblock) and count[0] < max_files:
                    inode_num = struct.unpack_from("<I", dblock, pos)[0]
                    rec_len = struct.unpack_from("<H", dblock, pos + 4)[0]
                    if rec_len == 0:
                        break
                    name_len = dblock[pos + 6]
                    if pos + rec_len > len(dblock):
                        break
                    dname = dblock[pos + 8 : pos + 8 + name_len].decode("utf-8", errors="replace")
                    pos += rec_len
                    if inode_num == 0 or dname in (".", ".."):
                        continue
                    yield from process_inode(inode_num, full)

    yield from process_inode(2, "")


def iter_iso9660(image: ImageSource, max_files: int, max_file_bytes: int) -> Iterator[Tuple[str, bytes]]:
    """Walk ISO9660 filesystem (minimal, no Rock Ridge)."""
    pvd = image.read(0x8000, 2048)
    if len(pvd) < 0xA0 or pvd[0:1] != b"\x01" or pvd[1:6] != b"CD001":
        return
    yield from _iso_dir(image, 0x8000 + 0x9E, "", max_files, max_file_bytes, [0])


def _iso_dir(image, off, path, max_files, max_file_bytes, count):
    rec = image.read(off, 32)
    if len(rec) < 32:
        return
    rlen = rec[0]
    if rlen == 0:
        return
    if len(rec) < rlen:
        rec = image.read(off, rlen)
        if len(rec) < rlen:
            return
    extent = struct.unpack_from("<I", rec, 2)[0]
    size = struct.unpack_from("<I", rec, 6)[0]
    flags = rec[18]
    fid_len = min(rec[23], rlen - 24)
    fid = rec[24 : 24 + fid_len].decode("ascii", errors="replace").strip(";.")
    is_dir = bool(flags & 0x02)
    full = f"{path}/{fid}" if path else f"/{fid}"
    if is_dir:
        if fid in (".", ".."):
            pass
        else:
            yield from _iso_dir(image, extent * ISO_SECTOR, full, max_files, max_file_bytes, count)
    else:
        if count[0] >= max_files:
            return
        data = image.read(extent * ISO_SECTOR, min(size, max_file_bytes))
        yield full, data[:max_file_bytes]
        count[0] += 1
    if rlen > 0:
        yield from _iso_dir(image, off + rlen, path, max_files, max_file_bytes, count)


# ---------------------------------------------------------------------------
# High-level open + walk dispatch
# ---------------------------------------------------------------------------

def open_image(path: Path, fmt: Optional[str], max_size: int) -> ImageSource:
    """Open an image/archive and return an ImageSource."""
    if fmt is None:
        fmt = detect_image_format(path)
    if fmt == "encrypted_unsupported":
        raise EncryptedUnsupported(f"{path} is an encrypted volume (LUKS/BitLocker); decryption not supported")
    if fmt == "unsupported":
        raise UnsupportedFormat(f"{path}: unsupported or unrecognized image format")
    if fmt == "raw":
        return RawImage(path)
    if fmt == "ewf":
        return EwfImage(path, max_size)
    if fmt == "qcow2":
        return Qcow2Image(path, max_size)
    if fmt == "vhd":
        return VhdImage(path, max_size)
    if fmt == "vmdk":
        return VmdkImage(path, max_size)
    if fmt in ("zip", "tar", "gzip", "bzip2", "xz"):
        return ArchiveImage(path, fmt, max_size)
    raise UnsupportedFormat(f"{path}: format '{fmt}' not implemented")


def iter_filesystem_files(
    image: ImageSource,
    fmt: str,
    max_files: int,
    max_file_bytes: int,
) -> Iterator[Tuple[str, bytes]]:
    """Dispatch to the right filesystem walker for a container image."""
    if fmt in ("fat12", "fat16", "fat32", "fat"):
        yield from iter_fat(image, max_files, max_file_bytes)
    elif fmt == "ntfs":
        yield from iter_ntfs(image, max_files, max_file_bytes)
    elif fmt in ("ext2", "ext3", "ext4", "ext"):
        yield from iter_ext(image, max_files, max_file_bytes)
    elif fmt == "iso9660":
        yield from iter_iso9660(image, max_files, max_file_bytes)
    else:
        yield "disk.image", image.read(0, min(image.size(), max_file_bytes))


def detect_filesystem(image: ImageSource) -> str:
    """Heuristically detect filesystem type from boot sector / superblock."""
    boot = image.read(0, SECTOR)
    if len(boot) >= 0x1F and boot[0x1FE:0x200] == b"\x55\xAA":
        oem = boot[0x03:0x0B]
        if oem == b"NTFS    ":
            return "ntfs"
        return "fat"
    sb = image.read(1024, 1024)
    if len(sb) >= 0x3A and struct.unpack_from("<H", sb, 0x38)[0] == EXT_MAGIC:
        return "ext"
    iso = image.read(0x8000, 7)
    if iso[1:6] == b"CD001":
        return "iso9660"
    return "unknown"


# ---------------------------------------------------------------------------
# Image analysis summary (for SABRE integration)
# ---------------------------------------------------------------------------

def analyze_image(path: Path, max_size: int, max_files: int, max_file_bytes: int, depth: int = 3) -> dict:
    """Produce a summary dict describing an image/archive and its contents."""
    fmt = detect_image_format(path)
    summary: dict = {
        "path": str(path),
        "format": fmt,
        "encrypted": fmt == "encrypted_unsupported",
        "partitions": [],
        "filesystem": None,
        "file_count": 0,
        "total_extracted_bytes": 0,
        "files": [],
        "error": None,
    }
    if fmt == "encrypted_unsupported":
        summary["error"] = "Encrypted volume (LUKS/BitLocker); decryption not supported"
        return summary
    if fmt == "unsupported":
        summary["error"] = "Unrecognized or unsupported image format"
        return summary
    try:
        image = open_image(path, fmt, max_size)
    except (ImageError, UnsupportedFormat, EncryptedUnsupported) as exc:
        summary["error"] = str(exc)
        return summary
    with image:
        summary["size_bytes"] = image.size()
        if fmt == "raw":
            mbr = parse_mbr(image)
            if mbr:
                summary["partitions"] = [
                    {"index": p.index, "type": p.type, "start_sector": p.start_sector, "size_sectors": p.size_sectors}
                    for p in mbr
                ]
            else:
                gpt = parse_gpt(image)
                if gpt:
                    summary["partitions"] = [
                        {"index": p.index, "type": p.type, "start_sector": p.start_sector, "size_sectors": p.size_sectors}
                        for p in gpt
                    ]
        fs = detect_filesystem(image)
        summary["filesystem"] = fs
        if fs != "unknown" and depth > 0:
            try:
                for fpath, data in iter_filesystem_files(image, fs, max_files, max_file_bytes):
                    summary["files"].append({"path": fpath, "size_bytes": len(data)})
                    summary["total_extracted_bytes"] += len(data)
                    summary["file_count"] += 1
                    if summary["file_count"] >= max_files:
                        break
            except ImageError as exc:
                summary["error"] = f"Filesystem walk error: {exc}"
    return summary
