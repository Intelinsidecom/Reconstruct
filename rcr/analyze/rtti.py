"""MSVC RTTI decoding: recover class names, namespaces and base-class chains.

A shipped MSVC binary keeps its RTTI even when the PDB is gone, because the
vtables need it at runtime. That makes it the single best source of real names
in a symbol-less client.

Layout on 32-bit MSVC:

    TypeDescriptor        +0  pVFTable   +4  spare   +8  name (".?AVClass@Scope@@")
    CompleteObjectLocator +0  signature (1)  +4 offset  +8 cdOffset
                          +12 pTypeDescriptor (RVA)  +16 pClassHierarchy (RVA)
                          +20 pSelf (RVA)
    ClassHierarchyDescriptor +0 signature  +4 attributes  +8 numBases  +12 pBaseArray (RVA)
    BaseClassDescriptor   +0 pTypeDescriptor (RVA)  +4 numContainedBases
                          +8 PMD{mdisp, pdisp, vdisp}  +20 attributes
    vtable                [-1] pCompleteObjectLocator   [0..] virtual functions

The decoder walks vtables found in the data sections, resolves each one to its
COL, and therefore to a class name and an inheritance chain.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from typing import Any

from ..platform import BinaryImage

TYPE_PREFIX = b".?A"

# ".?AVPartInstance@RBX@@" -> name "PartInstance", scopes ["RBX"]
NAME_RE = re.compile(rb"\.\?A([VUWT4])([^@]{1,200})(@[A-Za-z0-9_@$?]*)?@@")


@dataclass
class RTTIClass:
    name: str
    namespace: str = ""
    scopes: list[str] = field(default_factory=list)
    bases: list[str] = field(default_factory=list)
    vtable: int = 0
    slots: list[int] = field(default_factory=list)
    template: bool = False

    @property
    def full_name(self) -> str:
        return "::".join(self.scopes + [self.name])

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "namespace": self.namespace,
            "full_name": self.full_name,
            "bases": self.bases,
            "vtable": self.vtable,
            "slots": self.slots,
            "template": self.template,
        }


def decode_type_name(raw: bytes) -> tuple[str, list[str], bool] | None:
    """Decode one mangled type-descriptor name into (leaf, scopes, is_template).

    Returns None when the name is not a plain class/struct/enum name.

    ".?AVPartInstance@RBX@@"      -> ("PartInstance", ["RBX"], False)
    ".?AV?$ValueGetSet@E@FLog@@"  -> ("ValueGetSet", ["E", "FLog"], True)
    """
    if not raw.startswith(TYPE_PREFIX) or len(raw) < 6:
        return None
    kind = raw[3:4]
    body = raw[4:]
    if not body.endswith(b"@@"):
        return None
    parts = body[:-2].split(b"@")
    if not parts or not parts[0]:
        return None

    is_template = parts[0].startswith(b"?$")
    leaf_raw = parts[0][2:] if is_template else parts[0]
    if not leaf_raw:
        return None
    leaf = leaf_raw.decode("latin-1")

    scopes: list[str] = []
    for part in parts[1:]:
        if not part:
            continue
        if not re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_]*", part):
            continue
        scopes.append(part.decode("latin-1"))
    scopes.reverse()
    if kind == b"W":
        # an enum: ".?AW4Colour@RBX@@"
        if leaf_raw.startswith(b"4"):
            leaf = leaf_raw[1:].decode("latin-1")
        return leaf, scopes, False
    return leaf, scopes, is_template


def type_descriptors(image: BinaryImage) -> list[RTTIClass]:
    """Every MSVC type descriptor in the image, with or without a vtable.

    A type descriptor is a static object whose name is the mangled class
    name, so it survives even when the binary carries no classic RTTI at
    all. In the 2016 UWP client the engine itself was built without RTTI,
    but the C++/WinRT and .NET Native layers still leave thousands of real
    Roblox class names behind this way.
    """
    out: list[RTTIClass] = []
    seen: set[str] = set()
    for section in image.sections:
        if section.executable:
            continue
        start = section.va - image.base
        blob = image.image[start:start + section.vsize]
        if not blob:
            continue
        position = blob.find(TYPE_PREFIX)
        while position >= 0:
            end = blob.find(b"\0", position)
            if 0 < end - position < 250:
                decoded = decode_type_name(blob[position:end])
                if decoded:
                    leaf, scopes, is_template = decoded
                    key = "::".join(scopes + [leaf])
                    if key not in seen:
                        seen.add(key)
                        out.append(RTTIClass(
                            name=leaf,
                            namespace="::".join(scopes),
                            scopes=scopes,
                            template=is_template,
                        ))
            position = blob.find(TYPE_PREFIX, position + 3)
    return out


def _type_descriptor_at(image: BinaryImage, rva: int) -> tuple[str, list[str], bool] | None:
    """Read the TypeDescriptor at RVA and decode its name."""
    va = image.base + rva
    name_ptr = image.read(va + 8, 4)
    if len(name_ptr) < 4:
        return None
    name_va = int.from_bytes(name_ptr, "little")
    if not image.in_image(name_va):
        return None
    raw = image.read(name_va, 256)
    stop = raw.find(b"\0")
    if stop <= 0:
        return None
    return decode_type_name(raw[:stop])


def _read_col(image: BinaryImage, col_va: int) -> dict[str, Any] | None:
    """Decode a CompleteObjectLocator."""
    raw = image.read(col_va, 24)
    if len(raw) < 24:
        return None
    signature, offset, cd_offset, type_rva, hierarchy_rva, self_rva = struct.unpack("<IIIIII", raw)
    if signature not in (0, 1):
        return None
    return {
        "va": col_va,
        "signature": signature,
        "offset": offset,
        "cd_offset": cd_offset,
        "type_rva": type_rva,
        "hierarchy_rva": hierarchy_rva,
        "self_rva": self_rva,
    }


def _read_bases(image: BinaryImage, hierarchy_rva: int) -> list[str]:
    """Read the base-class chain out of a ClassHierarchyDescriptor."""
    out: list[str] = []
    va = image.base + hierarchy_rva
    raw = image.read(va, 16)
    if len(raw) < 16:
        return out
    signature, attributes, count, base_array_rva = struct.unpack("<IIII", raw)
    if signature not in (0, 1) or not 1 <= count <= 64:
        return out
    for index in range(count):
        entry = image.read(image.base + base_array_rva + index * 4, 4)
        if len(entry) < 4:
            break
        bcd_rva = int.from_bytes(entry, "little")
        bcd = image.read(image.base + bcd_rva, 8)
        if len(bcd) < 8:
            break
        type_rva = int.from_bytes(bcd[:4], "little")
        decoded = _type_descriptor_at(image, type_rva)
        if decoded:
            out.append(decoded[0])
    return out


def find_vtables(image: BinaryImage) -> list[tuple[int, list[int]]]:
    """Find vtables in the data sections: (vtable VA, [slot function VAs]).

    A vtable is a run of pointers into .text; the pointer immediately before the
    run points at a CompleteObjectLocator.
    """
    text_va = image.text_va
    text_end = image.text_end
    found: list[tuple[int, list[int]]] = []
    seen: set[int] = set()

    for section in image.sections:
        if section.executable:
            continue
        start = section.va
        end = section.va + section.vsize
        offset = start - image.base
        blob = image.image[offset:offset + section.vsize]
        if not blob:
            continue
        position = 0
        while position + 4 <= len(blob):
            value = struct.unpack_from("<I", blob, position)[0]
            if text_va <= value < text_end:
                run_start = position
                slots: list[int] = []
                while position + 4 <= len(blob):
                    value = struct.unpack_from("<I", blob, position)[0]
                    if not (text_va <= value < text_end):
                        break
                    slots.append(value)
                    position += 4
                if len(slots) >= 1 and run_start >= 4:
                    vtable_va = start + run_start
                    if vtable_va not in seen:
                        seen.add(vtable_va)
                        found.append((vtable_va, slots))
            else:
                position += 4
    return found


def recover(image: BinaryImage) -> list[RTTIClass]:
    """Recover every RTTI class in the image.

    Two sources are merged:

    * vtables with a classic MSVC CompleteObjectLocator, which give the
      class name *and* the inheritance chain *and* the virtual slot order;
    * bare type descriptors, which give the class name only.

    The second source matters because a client can be built without RTTI for
    its own classes; the names still appear, courtesy of the ABI layers the
    engine sits on.
    """
    classes: list[RTTIClass] = []
    seen: dict[str, RTTIClass] = {}

    for vtable_va, slots in find_vtables(image):
        col_pointer = image.dword(vtable_va - 4)
        if col_pointer is None:
            continue
        col = _read_col(image, col_pointer)
        if not col:
            continue
        decoded = _type_descriptor_at(image, col["type_rva"])
        if not decoded:
            continue
        leaf, scopes, is_template = decoded
        key = "::".join(scopes + [leaf])
        if key in seen:
            existing = seen[key]
            existing.slots.extend(slots)
            continue
        bases = _read_bases(image, col["hierarchy_rva"]) if col["hierarchy_rva"] else []
        entry = RTTIClass(
            name=leaf,
            namespace="::".join(scopes),
            scopes=scopes,
            bases=[base for base in bases if base != leaf],
            vtable=vtable_va,
            slots=slots,
            template=is_template,
        )
        seen[key] = entry
        classes.append(entry)

    for entry in type_descriptors(image):
        key = entry.full_name
        if key in seen:
            continue
        seen[key] = entry
        classes.append(entry)
    return classes


def class_map(classes: list[RTTIClass]) -> dict[str, RTTIClass]:
    return {entry.full_name: entry for entry in classes}


def function_owners(classes: list[RTTIClass]) -> dict[int, list[RTTIClass]]:
    """Map a function VA to the classes whose vtable contains it.

    A function in several vtables belongs to the most derived one; the caller
    decides how to use that, so every owner is returned.
    """
    owners: dict[int, list[RTTIClass]] = {}
    for entry in classes:
        for slot_va in entry.slots:
            owners.setdefault(slot_va, []).append(entry)
    return owners
