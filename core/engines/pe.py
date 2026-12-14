"""Static PE inspection shared by the ML model, the heuristics and Deep Analysis.

One pefile parse per file; everything downstream reads from PEInfo.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

import numpy as np
import pefile

MAX_PE_BYTES = 64 * 1024 * 1024

_STRINGS = re.compile(rb"[\x20-\x7f]{5,}")
_PATHS = re.compile(rb"c:\\", re.IGNORECASE)
_URLS = re.compile(rb"https?://", re.IGNORECASE)
_REGISTRY = re.compile(rb"HKEY_")
_MZ = re.compile(rb"MZ")

_DIR = pefile.DIRECTORY_ENTRY


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    p = counts[counts > 0] / len(data)
    return float(-(p * np.log2(p)).sum())


@dataclass
class Section:
    name: str
    entropy: float
    raw_size: int
    virtual_size: int
    executable: bool
    writable: bool


@dataclass
class PEInfo:
    is_pe: bool = False
    error: str = ""
    is_dll: bool = False
    is_64bit: bool = False
    size: int = 0
    timestamp: int = 0
    sections: list[Section] = field(default_factory=list)
    imports: dict[str, list[str]] = field(default_factory=dict)   # dll -> functions
    exports: int = 0
    has_signature_blob: bool = False
    has_tls: bool = False
    has_debug: bool = False
    has_resources: bool = False
    has_relocations: bool = False
    entry_in_exec_section: bool = True
    overlay_size: int = 0
    ember: list[float] | None = None  # 30 features for the LightGBM model
    strings_sample: list[str] = field(default_factory=list)

    @property
    def import_names(self) -> set[str]:
        return {fn for fns in self.imports.values() for fn in fns}


def _data_dir_present(pe: pefile.PE, name: str) -> bool:
    try:
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[_DIR[name]]
        return d.VirtualAddress != 0 and d.Size != 0
    except Exception:
        return False


def inspect(path: str, data: bytes | None = None) -> PEInfo:
    info = PEInfo()
    try:
        info.size = os.path.getsize(path)
        if data is None:
            with open(path, "rb") as f:
                head = f.read(2)
                if head != b"MZ":
                    return info
                if info.size > MAX_PE_BYTES:
                    info.error = "File too large for static PE analysis"
                    return info
                data = head + f.read()
        elif data[:2] != b"MZ":
            return info
        pe = pefile.PE(data=data, fast_load=True)
    except pefile.PEFormatError:
        return info
    except OSError as e:
        info.error = str(e)
        return info
    except Exception as e:  # pefile can raise anything on hostile input
        info.error = f"PE parse error: {e}"
        return info

    try:
        info.is_pe = True
        fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
        info.is_dll = bool(fh.Characteristics & 0x2000)
        info.is_64bit = oh.Magic == 0x20B
        info.timestamp = fh.TimeDateStamp
        info.has_signature_blob = _data_dir_present(pe, "IMAGE_DIRECTORY_ENTRY_SECURITY")
        info.has_tls = _data_dir_present(pe, "IMAGE_DIRECTORY_ENTRY_TLS")
        info.has_debug = _data_dir_present(pe, "IMAGE_DIRECTORY_ENTRY_DEBUG")
        info.has_resources = _data_dir_present(pe, "IMAGE_DIRECTORY_ENTRY_RESOURCE")
        info.has_relocations = _data_dir_present(pe, "IMAGE_DIRECTORY_ENTRY_BASERELOC")

        try:
            pe.parse_data_directories(directories=[
                _DIR["IMAGE_DIRECTORY_ENTRY_IMPORT"], _DIR["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        except Exception:
            pass
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            dll = (entry.dll or b"").decode("ascii", "ignore").lower()
            fns = [imp.name.decode("ascii", "ignore") for imp in entry.imports if imp.name]
            info.imports.setdefault(dll, []).extend(fns)
        exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        info.exports = len(exp.symbols) if exp else 0

        ep = oh.AddressOfEntryPoint
        ep_ok = False
        for s in pe.sections:
            raw = s.get_data()
            sec = Section(
                name=s.Name.rstrip(b"\x00").decode("ascii", "ignore") or "?",
                entropy=round(entropy(raw), 3),
                raw_size=s.SizeOfRawData,
                virtual_size=s.Misc_VirtualSize,
                executable=bool(s.Characteristics & 0x20000000),
                writable=bool(s.Characteristics & 0x80000000),
            )
            info.sections.append(sec)
            if s.VirtualAddress <= ep < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
                ep_ok = sec.executable
        info.entry_in_exec_section = ep_ok or ep == 0

        try:
            ov = pe.get_overlay_data_start_offset()
            info.overlay_size = (len(data) - ov) if ov else 0
        except Exception:
            info.overlay_size = 0

        info.ember = _ember_features(pe, data, info)
    except Exception as e:
        info.error = f"PE analysis error: {e}"
    finally:
        try:
            pe.close()
        except Exception:
            pass
    return info


def _ember_features(pe: pefile.PE, data: bytes, info: PEInfo) -> list[float]:
    """Reproduces the 30 EMBER features the bundled LightGBM model was trained on:
    string stats, general file info and selected header fields."""
    strings = _STRINGS.findall(data)
    if strings:
        lengths = [len(s) for s in strings]
        avlength = sum(lengths) / len(lengths)
        joined = np.frombuffer(b"".join(strings), dtype=np.uint8)
        total = int(joined.size)
        counts = np.bincount(joined, minlength=128)
        p = counts[counts > 0] / total
        ent = float(-(p * np.log2(p)).sum())
        info.strings_sample = [s.decode("ascii", "ignore") for s in strings[:4000]]
    else:
        avlength, total, ent = 0.0, 0, 0.0

    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    return [
        float(len(strings)), float(avlength), float(total), float(ent),
        float(len(_PATHS.findall(data))), float(len(_URLS.findall(data))),
        float(len(_REGISTRY.findall(data))), float(len(_MZ.findall(data))),
        float(len(data)), float(oh.SizeOfImage),
        float(info.has_debug), float(info.exports),
        float(sum(len(v) for v in info.imports.values())),
        float(info.has_relocations), float(info.has_resources),
        float(info.has_signature_blob), float(info.has_tls),
        float(fh.NumberOfSymbols),
        float(fh.TimeDateStamp),
        float(oh.MajorImageVersion), float(oh.MinorImageVersion),
        float(oh.MajorLinkerVersion), float(oh.MinorLinkerVersion),
        float(oh.MajorOperatingSystemVersion), float(oh.MinorOperatingSystemVersion),
        float(oh.MajorSubsystemVersion), float(oh.MinorSubsystemVersion),
        float(oh.SizeOfCode), float(oh.SizeOfHeaders), float(oh.SizeOfHeapCommit),
    ]
