#!/usr/bin/env python3
"""
make_fixtures.py - Generate synthetic forensic image fixtures for SABRE testing.

All fixtures are hand-built with stdlib only (no mkfs, qemu-img, etc.).
Each fixture contains a small PE-like binary with embedded IOC strings so we
can verify end-to-end IOC extraction from inside forensic images.
"""

import hashlib
import io
import lzma
import os
import struct
import tarfile
import zipfile
import zlib
from pathlib import Path

OUT = Path("fixtures")
OUT.mkdir(exist_ok=True)

# A tiny PE-like blob with embedded IOCs (not a real PE, just printable strings)
IOC_BLOB = b"""
MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00
This program cannot be run in DOS mode.
\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00
PE\x00\x00
http://198.51.100.45/gate.php?key=secret123
C2Callback123
Global\\SABRETestMutex
Software\\Microsoft\\Windows\\CurrentVersion\\Run\\SABRE
malicious-c2-domain.internal
"""

IOC_BLOB2 = b"""
MZ\x90\x00\x02\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00
Second stage payload.
PE\x00\x00
https://evil.example.net/beacon
Global\\SecondStageMutex
"""


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ---------------------------------------------------------------------------
# 1. RAW disk image with MBR + FAT16 filesystem
# ---------------------------------------------------------------------------

def make_fat16_image() -> bytes:
    """Build a minimal FAT12/16 image: boot sector + FAT + root dir + one file."""
    bps = 512
    spc = 1
    rsvd = 1
    nfats = 1
    root_entries = 224
    fat_sectors = 9
    total_sectors = 2880  # 1.44MB floppy
    data_start = (rsvd + nfats * fat_sectors) * bps

    # Boot sector
    boot = bytearray(bps)
    boot[0:3] = b"\xeb\x3c\x90"
    boot[3:11] = b"SABREFAT"
    struct.pack_into("<H", boot, 0x0B, bps)
    boot[0x0D] = spc
    struct.pack_into("<H", boot, 0x0E, rsvd)
    boot[0x10] = nfats
    struct.pack_into("<H", boot, 0x11, root_entries)
    struct.pack_into("<H", boot, 0x13, total_sectors)
    boot[0x15] = 0xF8
    struct.pack_into("<H", boot, 0x16, fat_sectors)
    struct.pack_into("<I", boot, 0x20, 0)
    struct.pack_into("<H", boot, 0x16, fat_sectors)
    boot[0x1FE:0x200] = b"\x55\xAA"

    # FAT: media descriptor + reserved clusters
    fat = bytearray(fat_sectors * bps)
    fat[0] = 0xF8
    fat[1] = 0xFF
    fat[2] = 0xFF
    # Cluster 2 -> end of chain (0xFFF for FAT12, 0xFFFF for FAT16)
    struct.pack_into("<H", fat, 4, 0xFFFF)

    # Root directory
    root_dir_offset = data_start
    root_dir_sectors = ((root_entries * 32) + bps - 1) // bps
    cluster_data_start = root_dir_offset + root_dir_sectors * bps
    root_dir = bytearray(root_entries * 32)
    # Volume label entry
    root_dir[0:11] = b"SABREVOL   "
    root_dir[0x0B] = 0x08
    # File entry: IOCFILE  TXT
    name = b"IOCFILE  "
    ext = b"TXT"
    root_dir[32:32 + 8] = name
    root_dir[32 + 8:32 + 11] = ext
    root_dir[32 + 0x0B] = 0x20  # archive
    struct.pack_into("<H", root_dir, 32 + 0x14, 0)  # cluster high
    struct.pack_into("<H", root_dir, 32 + 0x1A, 2)  # cluster low = 2
    struct.pack_into("<I", root_dir, 32 + 0x1C, len(IOC_BLOB))

    # Data region: cluster 2 at cluster_data_start + (2-2)*spc*bps = cluster_data_start
    file_offset = cluster_data_start

    # Assemble image
    img = bytearray(total_sectors * bps)
    img[0:bps] = boot
    img[bps:bps + len(fat)] = fat
    img[root_dir_offset:root_dir_offset + len(root_dir)] = root_dir
    img[file_offset:file_offset + len(IOC_BLOB)] = IOC_BLOB
    return bytes(img)


# ---------------------------------------------------------------------------
# 2. ISO9660 image
# ---------------------------------------------------------------------------

def make_iso9660_image() -> bytes:
    """Build a minimal ISO9660 image with PVD + root dir + one file."""
    sector = 2048
    img = bytearray(sector * 100)  # ~200KB

    # Boot record (sector 0) - empty
    # PVD at sector 16 (0x8000)
    pvd_off = 16 * sector
    pvd = bytearray(sector)
    pvd[0] = 0x01
    pvd[1:6] = b"CD001"
    pvd[6] = 0x01
    pvd[8:40] = b"SABRE_ISO_VOLUME        "
    # Write PVD
    img[pvd_off:pvd_off + sector] = pvd
    # Root directory record at PVD + 0x9E
    root_rec_off = pvd_off + 0x9E
    # Directory record: len=34, extent LBA, size, flags=2 (dir), file id len=1
    rec = bytearray(34)
    rec[0] = 34  # length
    rec[2:6] = struct.pack("<I", 18)  # extent LBA = 18
    rec[6:10] = struct.pack("<I", 1)  # data length = 1 (for ".")
    rec[18] = 0x02  # flags = directory
    rec[23] = 1  # file id len
    rec[24] = 0x2E  # file id "."
    img[root_rec_off:root_rec_off + 34] = rec

    # File directory entry at sector 18
    file_off = 18 * sector
    # File record: len=37, extent=19, size=len(IOC_BLOB), flags=0, name="IOC.TXT"
    frec = bytearray(37)
    frec[0] = 37
    frec[2:6] = struct.pack("<I", 19)  # extent LBA
    frec[6:10] = struct.pack("<I", len(IOC_BLOB))  # data length
    frec[18] = 0x00  # flags = file
    frec[23] = 7  # file id len
    frec[24:31] = b"IOC.TXT;1"
    img[file_off:file_off + 37] = frec

    # File data at sector 19
    data_off = 19 * sector
    img[data_off:data_off + len(IOC_BLOB)] = IOC_BLOB
    return bytes(img)


# ---------------------------------------------------------------------------
# 3. ext2 image
# ---------------------------------------------------------------------------

def make_ext2_image() -> bytes:
    """Build a minimal ext2 image: superblock + group desc + inode + data block."""
    block_size = 1024
    img = bytearray(block_size * 100)

    # Superblock at offset 1024
    sb_off = 1024
    sb = bytearray(block_size)
    struct.pack_into("<I", sb, 0x00, 100)  # inodes_count
    struct.pack_into("<I", sb, 0x04, 100)  # blocks_count
    struct.pack_into("<I", sb, 0x14, 1)  # first_data_block = 1
    struct.pack_into("<I", sb, 0x18, 0)  # log_block_size = 0 (1024)
    struct.pack_into("<I", sb, 0x20, 8192)  # blocks_per_group
    struct.pack_into("<I", sb, 0x28, 100)  # inodes_per_group
    struct.pack_into("<H", sb, 0x38, 0xEF53)  # magic
    struct.pack_into("<H", sb, 0x58, 128)  # inode_size
    img[sb_off:sb_off + block_size] = sb

    # Group descriptor at block 2 (offset 2048)
    gd_off = 2 * block_size
    gd = bytearray(block_size)
    struct.pack_into("<I", gd, 0x08, 3)  # inode table at block 3
    img[gd_off:gd_off + block_size] = gd

    # Inode table at block 3 (offset 3072)
    inode_table_off = 3 * block_size
    inode_size = 128
    # Inode #2 (root directory)
    root_ino_off = inode_table_off + (2 - 1) * inode_size
    root_ino = bytearray(inode_size)
    struct.pack_into("<H", root_ino, 0x00, 0x4000)  # mode = dir
    struct.pack_into("<I", root_ino, 0x04, 1024)  # size
    struct.pack_into("<I", root_ino, 0x1C, 1)  # blocks
    struct.pack_into("<I", root_ino, 0x28, 4)  # block 0 = block 4
    img[root_ino_off:root_ino_off + inode_size] = root_ino

    # Inode #3 (file IOC.TXT)
    file_ino_off = inode_table_off + (3 - 1) * inode_size
    file_ino = bytearray(inode_size)
    struct.pack_into("<H", file_ino, 0x00, 0x8000)  # mode = regular
    struct.pack_into("<I", file_ino, 0x04, len(IOC_BLOB))  # size
    struct.pack_into("<I", file_ino, 0x1C, 1)  # blocks
    struct.pack_into("<I", file_ino, 0x28, 5)  # block 0 = block 5
    img[file_ino_off:file_ino_off + inode_size] = file_ino

    # Root directory data block at block 4 (offset 4096)
    root_data_off = 4 * block_size
    root_data = bytearray(block_size)
    # Entry for "." (inode 2)
    rec_len = 12
    name_len = 1
    root_data[0:4] = struct.pack("<I", 2)  # inode
    root_data[4:6] = struct.pack("<H", rec_len)
    root_data[6] = name_len
    root_data[7] = 0x02  # file type = dir
    root_data[8] = 0x2E  # "."
    # Entry for "IOC.TXT" (inode 3)
    rec_len2 = 16
    name_len2 = 7
    off = 12
    root_data[off:off + 4] = struct.pack("<I", 3)
    root_data[off + 4:off + 6] = struct.pack("<H", rec_len2)
    root_data[off + 6] = name_len2
    root_data[off + 7] = 0x01  # file type = regular
    root_data[off + 8:off + 8 + name_len2] = b"IOC.TXT"
    img[root_data_off:root_data_off + block_size] = root_data

    # File data block at block 5 (offset 5120)
    file_data_off = 5 * block_size
    img[file_data_off:file_data_off + len(IOC_BLOB)] = IOC_BLOB

    return bytes(img)


# ---------------------------------------------------------------------------
# 4. NTFS image (minimal, resident $DATA)
# ---------------------------------------------------------------------------

def make_ntfs_image() -> bytes:
    """Build a minimal NTFS image with boot sector + MFT + resident $DATA."""
    bps = 512
    spc = 1
    cluster_bytes = bps * spc
    mft_lcn = 4  # MFT starts at cluster 4
    mft_record_size = 1024
    img_size = bps * 200
    img = bytearray(img_size)

    # Boot sector
    boot = bytearray(bps)
    boot[0:3] = b"\xeb\x52\x90"
    boot[3:11] = b"NTFS    "
    struct.pack_into("<H", boot, 0x0B, bps)
    boot[0x0D] = spc
    struct.pack_into("<Q", boot, 0x30, mft_lcn)  # MFT LCN
    boot[0x40] = 0x01  # clusters per MFT record (1 = 2 clusters = 1024 bytes)
    boot[0x1FE:0x200] = b"\x55\xAA"
    img[0:bps] = boot

    # MFT at cluster 4 (offset 4*512 = 2048)
    mft_off = mft_lcn * cluster_bytes

    # MFT record 5 = root directory
    root_rec_off = mft_off + 5 * mft_record_size
    root_rec = bytearray(mft_record_size)
    root_rec[0:4] = b"FILE"
    struct.pack_into("<H", root_rec, 0x14, 0x42)  # first attribute offset
    struct.pack_into("<H", root_rec, 0x16, 0x03)  # flags = in_use | directory

    # $STANDARD_INFORMATION attribute (resident)
    si_off = 0x42
    struct.pack_into("<I", root_rec, si_off + 0x00, 0x10)  # type
    struct.pack_into("<I", root_rec, si_off + 0x04, 0x38)  # length
    root_rec[si_off + 0x08] = 0x00  # non-resident = 0
    struct.pack_into("<I", root_rec, si_off + 0x10, 0x18)  # value length
    struct.pack_into("<H", root_rec, si_off + 0x14, si_off + 0x18)  # value offset

    # $FILE_NAME attribute (resident)
    fn_off = si_off + 0x38
    fn_value = "\\x00"  # placeholder
    fn_name = b"\\x00"  # root
    fn_val = struct.pack("<QQQQQBBH", 0, 0, 0, 0, 0, 0x10, 0x01, len(fn_name)) + fn_name
    struct.pack_into("<I", root_rec, fn_off + 0x00, 0x30)  # type
    struct.pack_into("<I", root_rec, fn_off + 0x04, 0x42 + len(fn_val))  # length
    root_rec[fn_off + 0x08] = 0x00
    struct.pack_into("<I", root_rec, fn_off + 0x10, len(fn_val))
    struct.pack_into("<H", root_rec, fn_off + 0x14, fn_off + 0x42)
    root_rec[fn_off + 0x42:fn_off + 0x42 + len(fn_val)] = fn_val

    img[root_rec_off:root_rec_off + mft_record_size] = root_rec

    # MFT record 6 = file IOC.TXT
    file_rec_off = mft_off + 6 * mft_record_size
    file_rec = bytearray(mft_record_size)
    file_rec[0:4] = b"FILE"
    struct.pack_into("<H", file_rec, 0x14, 0x42)
    struct.pack_into("<H", file_rec, 0x16, 0x01)  # flags = in_use

    # $FILE_NAME attribute
    fn_off2 = 0x42
    fn_name2 = b"IOC.TXT"
    fn_val2 = struct.pack("<QQQQQBBH", 0, 0, 0, 0, 0, 0x10, 0x01, len(fn_name2)) + fn_name2
    struct.pack_into("<I", file_rec, fn_off2 + 0x00, 0x30)
    struct.pack_into("<I", file_rec, fn_off2 + 0x04, 0x42 + len(fn_val2))
    file_rec[fn_off2 + 0x08] = 0x00
    struct.pack_into("<I", file_rec, fn_off2 + 0x10, len(fn_val2))
    struct.pack_into("<H", file_rec, fn_off2 + 0x14, fn_off2 + 0x42)
    file_rec[fn_off2 + 0x42:fn_off2 + 0x42 + len(fn_val2)] = fn_val2

    # $DATA attribute (resident)
    data_off = fn_off2 + 0x42 + len(fn_val2)
    struct.pack_into("<I", file_rec, data_off + 0x00, 0x80)  # type
    struct.pack_into("<I", file_rec, data_off + 0x04, 0x18 + len(IOC_BLOB))  # length
    file_rec[data_off + 0x08] = 0x00  # resident
    struct.pack_into("<I", file_rec, data_off + 0x10, len(IOC_BLOB))  # value length
    struct.pack_into("<H", file_rec, data_off + 0x14, data_off + 0x18)  # value offset
    file_rec[data_off + 0x18:data_off + 0x18 + len(IOC_BLOB)] = IOC_BLOB

    img[file_rec_off:file_rec_off + mft_record_size] = file_rec

    return bytes(img)


# ---------------------------------------------------------------------------
# 5. E01/EWF image
# ---------------------------------------------------------------------------

def make_ewf_image() -> bytes:
    """Build a minimal EWF image with one compressed chunk."""
    # File header (16 bytes)
    hdr = bytearray(16)
    hdr[0:8] = b"EVF\x09\x0d\x0a\xff\x00"
    hdr[8] = 0x01  # version
    struct.pack_into("<H", hdr, 9, 1)  # segment number

    # Volume section (76 bytes)
    vol = bytearray(76)
    vol[0] = 0x05  # media type
    struct.pack_into("<I", vol, 4, 1)  # amount_of_chunks = 1
    struct.pack_into("<I", vol, 8, 64)  # sectors_per_chunk
    struct.pack_into("<I", vol, 12, 512)  # bytes_per_sector
    struct.pack_into("<Q", vol, 16, 64)  # amount_of_sectors

    # Compress chunk data (32KB uncompressed)
    chunk_data = IOC_BLOB * 200  # pad to ~32KB
    chunk_data = chunk_data[:CHUNK_32K]
    compressed = zlib.compress(chunk_data)

    # Table section header (24 bytes)
    tbl_hdr = bytearray(24)
    struct.pack_into("<I", tbl_hdr, 0, 1)  # amount_of_chunks
    struct.pack_into("<I", tbl_hdr, 0x14, 0)  # checksum (skip)

    # Chunk offset: bit31 = compressed flag, rest = file offset
    table_offset = 16 + 76 + 24
    chunk_offset = table_offset + 4  # after the 4-byte offset entry
    offset_val = chunk_offset | 0x80000000  # compressed flag

    # Chunk footer (4-byte Adler-32)
    footer = struct.pack("<I", zlib.adler32(struct.pack("<I", offset_val)) & 0xFFFFFFFF)

    img = bytearray()
    img += hdr
    img += vol
    img += tbl_hdr
    img += struct.pack("<I", offset_val)
    img += footer
    img += compressed

    return bytes(img)


# ---------------------------------------------------------------------------
# 6. QCOW2 image
# ---------------------------------------------------------------------------

def make_qcow2_image() -> bytes:
    """Build a minimal QCOW2 image with one data cluster."""
    cluster_bits = 16  # 64KB clusters
    cluster_size = 1 << cluster_bits
    l1_size = 1
    l1_off = 72  # right after header
    l2_off = l1_off + l1_size * 8
    data_off = l2_off + cluster_size  # L2 table occupies one cluster

    # Header (72 bytes)
    hdr = bytearray(72)
    hdr[0:4] = b"QFI\xfb"
    struct.pack_into(">QIIQIIQIIIQ", hdr, 0,
        2,  # version
        0,  # backing_file_offset
        cluster_bits,
        cluster_size,  # size (small)
        0,  # crypt_method
        l1_size,
        l1_off,
        0,  # refcount_table_offset
        0,
        0,
        0,
    )

    # L1 table: one entry -> L2 table offset
    l1_entry = l2_off  # bit0 clear = allocated
    l1 = struct.pack(">Q", l1_entry)

    # L2 table: cluster_size/8 entries, first one -> data_off
    l2 = bytearray(cluster_size)
    struct.pack_into(">Q", l2, 0, data_off)  # allocated cluster at data_off

    # Data cluster
    data = IOC_BLOB.ljust(cluster_size, b"\x00")

    img = bytearray()
    img += hdr
    img += l1
    img += l2
    img += data
    return bytes(img)


# ---------------------------------------------------------------------------
# 7. VHD dynamic image
# ---------------------------------------------------------------------------

def make_vhd_dynamic_image() -> bytes:
    """Build a minimal dynamic VHD with one allocated block."""
    bps = 512
    block_size = 2 * 1024 * 1024  # 2 MiB
    bitmap_secs = (block_size // bps + 7) // 8
    bitmap_secs = (bitmap_secs + bps - 1) // bps * bps // bps
    block_start_secs = 1 + bitmap_secs  # bitmap + data within block
    block_data_off = block_start_secs * bps  # payload offset within block

    # Footer (512 bytes, big-endian) at end of file
    cur_size = block_size
    data_offset = 512  # dynamic header right after footer? No, footer is at end.
    # Actually dynamic header is at data_offset. Let's put footer at end.

    # Build the file layout:
    # [dynamic header][BAT][block 0: bitmap + data][... padding ...][footer]

    dynamic_header_size = 1024
    bat_entries = 1
    bat_size = bat_entries * 4
    header_off = 0
    bat_off = header_off + dynamic_header_size
    block_off = bat_off + bat_size
    # Align block_off to sector
    block_off = (block_off + bps - 1) // bps * bps

    footer_off = block_off + block_size
    total_size = footer_off + 512

    img = bytearray(total_size)

    # Dynamic header
    dh = bytearray(dynamic_header_size)
    dh[0:8] = b"cxsparse"
    struct.pack_into(">I", dh, 0x08, footer_off)  # data_offset (footer location)
    struct.pack_into(">I", dh, 0x10, bat_off)  # table_offset
    struct.pack_into(">I", dh, 0x18, 1)  # header version
    struct.pack_into(">I", dh, 0x1C, bat_entries)  # max table entries
    struct.pack_into(">I", dh, 0x20, block_size)  # block size
    struct.pack_into(">I", dh, 0x24, 0)  # checksum (skip)
    img[header_off:header_off + dynamic_header_size] = dh

    # BAT: one entry = block sector offset
    bat_val = block_off // bps
    img[bat_off:bat_off + 4] = struct.pack(">I", bat_val)

    # Block 0: sector bitmap + payload
    bitmap = bytearray(bitmap_secs * bps)
    # Mark first sector as allocated (MSB first)
    bitmap[0] = 0x80
    img[block_off:block_off + len(bitmap)] = bitmap
    img[block_off + len(bitmap):block_off + len(bitmap) + len(IOC_BLOB)] = IOC_BLOB

    # Footer
    footer = bytearray(512)
    footer[0:8] = b"conectix"
    struct.pack_into(">I", footer, 0x08, 0x00010000)  # features
    struct.pack_into(">I", footer, 0x0C, 0x00010003)  # version
    struct.pack_into(">Q", footer, 0x10, data_offset)  # data_offset
    struct.pack_into(">Q", footer, 0x18, 0)  # timestamp
    footer[0x1C:0x24] = b"SABREVHD"
    struct.pack_into(">I", footer, 0x24, 1)
    footer[0x24:0x28] = b"W2K "
    struct.pack_into(">Q", footer, 0x28, cur_size)  # original size
    struct.pack_into(">Q", footer, 0x30, cur_size)  # current size
    footer[0x38:0x3C] = b"\x00" * 4  # geometry
    struct.pack_into(">I", footer, 0x3C, 3)  # disk type = dynamic
    footer[0x40:0x44] = b"\x00" * 4  # checksum (skip)
    footer[0x44:0x54] = b"\x00" * 16  # unique id
    img[footer_off:footer_off + 512] = footer

    return bytes(img)


# ---------------------------------------------------------------------------
# 8. VMDK sparse image
# ---------------------------------------------------------------------------

def make_vmdk_sparse_image() -> bytes:
    """Build a minimal VMDK sparse image with one grain."""
    grain_size_sectors = 16  # 8KB grains
    grain_size_bytes = grain_size_sectors * 512
    num_gtes_per_gt = 128
    capacity_sectors = grain_size_sectors  # one grain

    # Header (512 bytes)
    hdr = bytearray(512)
    hdr[0:4] = b"KDMV"
    struct.pack_into("<I", hdr, 0x04, 1)  # version
    struct.pack_into("<Q", hdr, 0x08, capacity_sectors)
    struct.pack_into("<Q", hdr, 0x10, grain_size_sectors)
    struct.pack_into("<I", hdr, 0x18, 0)  # descriptor offset
    struct.pack_into("<I", hdr, 0x20, 0)  # descriptor size
    struct.pack_into("<I", hdr, 0x28, num_gtes_per_gt)
    struct.pack_into("<I", hdr, 0x2C, 0)  # rgd offset
    gd_off_secs = 1  # grain table at sector 1
    struct.pack_into("<I", hdr, 0x34, gd_off_secs)  # gd offset
    struct.pack_into("<I", hdr, 0x3C, 0)  # overhead
    hdr[0x44] = 0  # unclean shutdown
    hdr[0x45:0x49] = b"\x01\x02\x03\x04"  # endian markers

    # Grain Directory: one entry -> grain table sector
    gd = bytearray(512)
    gt_off_secs = 2
    struct.pack_into("<I", gd, 0, gt_off_secs)

    # Grain Table: num_gtes_per_gt entries, first one -> data sector
    gt = bytearray(512)
    data_sec = 3
    struct.pack_into("<I", gt, 0, data_sec)

    # Data grain
    data_off = data_sec * 512
    data = IOC_BLOB.ljust(grain_size_bytes, b"\x00")

    total = max(512, data_off + len(data))
    img = bytearray(total)
    img[0:512] = hdr
    img[512:512 + 512] = gd
    img[1024:1024 + 512] = gt
    img[data_off:data_off + len(data)] = data
    return bytes(img)


# ---------------------------------------------------------------------------
# 9. ZIP archive
# ---------------------------------------------------------------------------

def make_zip_archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("payload1.exe", IOC_BLOB)
        zf.writestr("subdir/payload2.dll", IOC_BLOB2)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# 10. TAR archive
# ---------------------------------------------------------------------------

def make_tar_archive() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in (("payload1.exe", IOC_BLOB), ("payload2.dll", IOC_BLOB2)):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


# ---------------------------------------------------------------------------
# 11. GZIP / BZ2 / XZ single-stream
# ---------------------------------------------------------------------------

def make_gzip_archive() -> bytes:
    return gzip.compress(IOC_BLOB)


def make_bz2_archive() -> bytes:
    import bz2
    return bz2.compress(IOC_BLOB)


def make_xz_archive() -> bytes:
    return lzma.compress(IOC_BLOB)


import gzip  # noqa: E402

CHUNK_32K = 32 * 1024

FIXTURES = {
    "fat16.img": make_fat16_image(),
    "iso9660.iso": make_iso9660_image(),
    "ext2.img": make_ext2_image(),
    "ntfs.img": make_ntfs_image(),
    "ewf.E01": make_ewf_image(),
    "qcow2.qcow2": make_qcow2_image(),
    "vhd.vhd": make_vhd_dynamic_image(),
    "vmdk.vmdk": make_vmdk_sparse_image(),
    "archive.zip": make_zip_archive(),
    "archive.tar": make_tar_archive(),
    "archive.gz": make_gzip_archive(),
    "archive.bz2": make_bz2_archive(),
    "archive.xz": make_xz_archive(),
    "raw_pe.bin": IOC_BLOB,
}

if __name__ == "__main__":
    for name, data in FIXTURES.items():
        p = OUT / name
        p.write_bytes(data)
        print(f"Wrote {p} ({len(data):,} bytes, sha256={sha256(data)[:16]}...)")
