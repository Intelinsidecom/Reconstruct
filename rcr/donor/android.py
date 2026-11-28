"""The Android build as a naming donor.

The Android x86 build of the game is an ELF shared object whose dynamic
symbol table still holds every function the compiler emitted that was
not hidden, all of them mangled in the Itanium ABI.  Its ``_ZTV``
symbols mark every vtable.  Together those give two ways to name the
Windows functions:

*By vtable slot.*  A class's vtable is a list of virtual functions in a
fixed order.  The Windows build has the same class, with the same
virtual functions, in nearly the same order.  The donor says what slot
three of ``Tile`` is called, and the target says which Windows function
sits in slot three of ``Tile``.  Where the two orders agree, the name
transfers.

*By literal.*  A function that prints ``options.music`` is the function
that prints ``options.music`` in every build.  The donor's strings and
the target's strings are the same strings, and a string that only one
function uses pins that function down.

Both routes write their findings into ``name_evidence``, where they can
be inspected, and only then into ``funcs.name``.
"""

from __future__ import annotations

import bisect
import collections
import json
import re
import sqlite3
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

from .. import names as namelib
from ..demangle import demangle_itanium_batch
from ..platform import BinaryImage, load as load_image


@dataclass
class DonorFunction:
    """One function in the donor."""
    addr: int
    name: str            # the demangled name
    mangled: str
    size: int = 0
    strings: set[str] = field(default_factory=set)


@dataclass
class Donor:
    """Everything the donor knows."""
    path: Path
    image: BinaryImage
    functions: dict[int, DonorFunction] = field(default_factory=dict)
    vtables: dict[str, list[int]] = field(default_factory=dict)
    #: The address of every literal -> its text.
    strings: dict[int, str] = field(default_factory=dict)
    #: The text of every literal -> the donor functions that mention it.
    string_functions: dict[str, set[int]] = field(default_factory=dict)
    #: The classes that a decompilation export names, with the address
    #: of each of their methods.  A class here is not necessarily a
    #: class with a vtable: the export names the plain classes too.
    classes: dict[str, list[int]] = field(default_factory=dict)
    _starts: Optional[list[int]] = None

    def function_starts(self) -> list[int]:
        if self._starts is None:
            self._starts = sorted(self.functions)
        return self._starts

    def owner_of(self, addr: int) -> Optional[DonorFunction]:
        """The function a code address belongs to."""
        starts = self.function_starts()
        index = bisect.bisect_right(starts, addr) - 1
        if index < 0:
            return None
        return self.functions.get(starts[index])


def load_ghidra_export(donor: Donor, export: Path,
                        log: Any = None) -> dict[str, Any]:
    """Read a decompilation export and add what it knows.

    A decompilation export holds a summary of the classes in the
    library and the address of each of their methods.  The symbol
    table says which functions exist and what they are called; the
    export says which class each of them belongs to, and it names the
    classes that have no vtable as well as the ones that do.

    The classes are added to the donor, and any method the symbol
    table did not name is named from the export.
    """
    export = Path(export)
    summary = export / "_class_summary.txt"
    if not summary.exists():
        if log is not None:
            log.step("no class summary at %s" % summary)
        return {"classes": 0, "named": 0}

    if log is not None:
        log.step("reading the class summary at %s" % summary)

    classes: dict[str, list[int]] = {}
    #: The address -> the name the export gives it.
    method_names: dict[int, str] = {}
    current = ""
    named = 0
    with summary.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.rstrip("\n")
            if not line or line.startswith("//"):
                continue
            if not line.startswith("    "):
                # The class line: "class Name  (N methods)"
                parts = line.split()
                current = parts[1] if len(parts) > 1 else ""
                if current:
                    classes.setdefault(current, [])
                continue
            parts = line.split()
            if len(parts) < 2 or not current:
                continue
            try:
                address = int(parts[0], 16)
            except ValueError:
                continue
            classes[current].append(address)
            # The method name is "Class::method".
            method = parts[1]
            if address not in method_names:
                method_names[address] = method
                named += 1

    donor.classes.update(classes)

    # Name any function the symbol table left unnamed.
    added = 0
    for address, name in method_names.items():
        function = donor.functions.get(address)
        if function is not None:
            # The symbol table's name is the better one: it is the
            # whole name, with the scope.
            continue
        donor.functions[address] = DonorFunction(
            addr=address, name=name, mangled="", size=0, strings=set())
        added += 1
    donor._starts = None

    if log is not None:
        log.step("the export names %d classes and %d methods; %d methods "
                 "are new" % (len(classes), len(method_names), added))
    return {"classes": len(classes), "methods": len(method_names),
            "named": added}


def load_donor(path: Path, with_strings: bool = True,
               log: Any = None) -> Donor:
    """Read a donor build and everything it can tell us.

    ``with_strings`` decides whether the literal cross references are
    worked out.  That pass scans the whole code section for every
    literal, and it is the slowest thing here by far, so a caller that
    only wants the symbol table can leave it out.
    """
    path = Path(path)
    if log is not None:
        log.step("loading donor %s" % path)
    image = load_image(path)
    donor = Donor(path=path, image=image)
    donor.vtables = image.vtables() if hasattr(image, "vtables") else {}
    donor.strings = image.strings() if hasattr(image, "strings") else {}
    if log is not None:
        log.step("donor: %d vtable classes, %d literals"
                 % (len(donor.vtables), len(donor.strings)))

    mangled = {addr: name for addr, name in image.symbols.items()
               if name.startswith("_Z") and not name.startswith(("_ZTV", "_ZTI", "_ZTS", "_ZTT"))}
    if log is not None:
        log.step("demangling %d donor symbols" % len(mangled))
    pretty = demangle_itanium_batch(sorted(set(mangled.values())), log=log)
    for addr, raw in mangled.items():
        text = pretty.get(raw, raw)
        if not text or text.startswith("vtable for") or text.startswith("typeinfo"):
            continue
        donor.functions[addr] = DonorFunction(addr=addr, name=text, mangled=raw)
    if log is not None:
        log.step("donor: %d named functions" % len(donor.functions))

    if not with_strings:
        return donor

    # Which function uses which literal.  The donor is position
    # independent, so a literal is reached through the GOT; the platform
    # layer undoes that and hands back the functions.
    #
    # The cross references come back keyed by the literal's address.  The
    # text is what gets compared with the target, so the text is the
    # key from here on.
    if hasattr(image, "literal_xrefs"):
        references = image.literal_xrefs(log=log)
        for address, owners in references.items():
            text = donor.strings.get(address)
            if not text:
                continue
            for owner in owners:
                function = donor.functions.get(owner)
                if function is None:
                    continue
                donor.string_functions.setdefault(text, set()).add(owner)
                function.strings.add(text)
    if log is not None:
        log.step("donor: %d literals are referenced from code"
                 % len(donor.string_functions))
    return donor


def import_symbols(conn: sqlite3.Connection, donor: Donor,
                   source: str = "android:dynsym") -> dict[str, int]:
    """Write the donor's symbol table into ``binary_symbols``."""
    rows = []
    for function in donor.functions.values():
        rows.append(("%08x" % function.addr, function.name, function.mangled,
                     "code", donor.path.name, "", 0, 0, source))
    conn.executemany(
        "INSERT OR REPLACE INTO binary_symbols"
        "(addr, name, aliases, kind, module, obj, flags, size, source) "
        "VALUES(?,?,?,?,?,?,?,?,?)", rows)
    conn.commit()
    return {"symbols": len(rows)}


# --- vtable transfer --------------------------------------------------------------

@dataclass
class SlotMatch:
    """One target function that a donor slot names."""
    cls: str
    slot: int
    addr: str
    donor_addr: int
    donor_name: str
    donor_mangled: str
    offset: int
    confidence: float
    why: str


def target_vtables(image: BinaryImage, log: Any = None) -> dict[str, list[int]]:
    """The target's vtables, keyed by class.

    MSVC keeps a Complete Object Locator in front of every vtable, and
    the locator points at the type descriptor, whose name is the
    mangled class name.  The vtable itself is the run of code pointers
    that follows the locator.

    A thirty two bit image is handled as well as a sixty four bit one:
    the pointers are four bytes, the type descriptor's header is eight
    bytes instead of sixteen, and the Complete Object Locator is four
    fields of four bytes instead of six.
    """
    import struct
    data = image.image
    base = image.base

    # The width of a pointer on this image.
    wide = image.arch not in ("x86", "arm", "armv7", "armv7s", "i386")
    pointer_size = 8 if wide else 4
    pointer_format = "<Q" if wide else "<I"
    # On ARM the low bit of a function pointer says whether the
    # function is Thumb code.
    thumb = image.arch in ("arm", "armv7", "armv7s", "thumb", "thumbv7")

    # Where the code is.
    #
    # A vtable slot holds the address of the function it points at.
    # On a sixty four bit image that is the full address; on a thirty
    # two bit image it is the full address too, and the linker leaves
    # a relocation for it, so the value in the file is already an
    # address rather than an offset.  Either way the slot is compared
    # with the section's address.
    text_ranges = [(s.va, s.va + s.vsize)
                   for s in image.sections if s.executable]

    def into_text(value: int) -> bool:
        # On ARM the low bit of a function pointer says whether the
        # function is Thumb code, so it is not part of the address.
        address = value & ~1 if thumb else value
        return any(start <= address < end for start, end in text_ranges)

    if log is not None:
        log.step("scanning target for MSVC type descriptors")
    # A type descriptor is a header followed by the decorated class
    # name.  The header holds the address of the vtable for the type
    # and a spare field that is zero.  The key here is the descriptor's
    # own RVA, because that is what a Complete Object Locator points
    # at.
    header_size = pointer_size * 2
    type_descriptors: dict[int, str] = {}
    for match in re.finditer(rb"\.\?A[VUWT4][^\x00]{1,200}@@", data):
        name_offset = match.start()
        descriptor = name_offset - header_size
        if descriptor < 0:
            continue
        vftable = struct.unpack_from(pointer_format, data, descriptor)[0]
        spare = struct.unpack_from(pointer_format, data,
                                   descriptor + pointer_size)[0]
        if wide:
            if (vftable >> 32) != (base >> 32):
                continue
        elif (vftable & 0xF0000000) != (base & 0xF0000000):
            continue
        if spare != 0:
            continue
        type_descriptors[descriptor] = data[name_offset:match.end()].decode("latin-1")
    if log is not None:
        log.step("target: %d type descriptors" % len(type_descriptors))

    # The Complete Object Locator points at the type descriptor, and
    # the signature that says so is always the first field of the
    # locator.
    #
    # On a sixty four bit image the locator is six fields of four
    # bytes: the signature, the offset, the cdOffset, the type
    # descriptor, the class descriptor and the self pointer.  On a
    # thirty two bit image the self pointer sits before the type
    # descriptor, so the descriptor is sixteen bytes into the locator
    # rather than twelve.
    descriptor_offset = 16 if not wide else 12
    locators: dict[int, int] = {}
    for section in image.sections:
        if section.executable:
            continue
        start = section.va - base
        blob = data[start:start + section.vsize]
        for offset in range(0, max(0, len(blob) - 24), 4):
            descriptor = struct.unpack_from("<I", blob, offset)[0]
            if descriptor not in type_descriptors:
                continue
            absolute = start + offset
            locator = absolute - descriptor_offset
            if locator < 0:
                continue
            if struct.unpack_from("<I", data, locator)[0] != 1:
                continue
            locators[locator] = descriptor
    if log is not None:
        log.step("target: %d complete object locators" % len(locators))

    out: dict[str, list[int]] = {}
    sections = [s for s in image.sections if not s.executable]
    for index, section in enumerate(sections):
        if log is not None:
            log.step("  scanning section %s (%d bytes) for vtables"
                     % (section.name, section.vsize))
        start = section.va - base
        blob = data[start:start + section.vsize]
        cursor = 0
        run = 0
        while cursor + pointer_size <= len(blob):
            value = struct.unpack_from(pointer_format, blob, cursor)[0]
            if into_text(value):
                run += 1
                cursor += pointer_size
                continue
            if run >= 2:
                _add_vtable(out, data, base, type_descriptors, locators,
                            start + cursor - run * pointer_size, run,
                            pointer_size, pointer_format, thumb)
            run = 0
            cursor += pointer_size
        if run >= 2:
            _add_vtable(out, data, base, type_descriptors, locators,
                        start + len(blob) - run * pointer_size, run,
                        pointer_size, pointer_format, thumb)
    if log is not None:
        log.step("target: %d vtable classes, %d slots"
                 % (len(out), sum(len(v) for v in out.values())))
    return out


def _add_vtable(out: dict[str, list[int]], data: bytes, base: int,
                type_descriptors: dict[int, str], locators: dict[int, int],
                slot_rva: int, run: int, pointer_size: int = 8,
                pointer_format: str = "<Q", thumb: bool = False) -> None:
    pointer_offset = slot_rva - pointer_size
    if pointer_offset < 0:
        return
    pointer = struct.unpack_from(pointer_format, data, pointer_offset)[0]
    # The pointer at the head of a vtable points at the Complete Object
    # Locator.  On ARM it may carry the Thumb bit, which is not part
    # of the address.
    if thumb:
        pointer &= ~1
    locator = pointer - base
    if locator not in locators:
        return
    raw = type_descriptors[locators[locator]]
    cls = msvc_class_name(raw)
    if not cls or cls in out:
        return
    slots = []
    for index in range(run):
        value = struct.unpack_from(pointer_format, data,
                                    slot_rva + index * pointer_size)[0]
        if thumb:
            value &= ~1
        slots.append(value & 0xFFFFFFFF)
    out[cls] = slots


def target_vtable_runs(image: BinaryImage,
                       log: Any = None,
                       known_functions: set[int] | None = None,
                       ) -> list[tuple[int, list[int]]]:
    """The target's vtables, found without any RTTI.

    Not every build emits the RTTI that ties a vtable to a class.  The
    ARM build of the game has the type descriptors but leaves their
    vtable pointers empty, so the class cannot be read out of the
    image.

    What is still there is the shape: a vtable is a run of pointers
    to functions, and the run is separated from the data around it.
    This finds those runs.  The class is worked out later, by
    matching the run against the donor's classes.

    Each run is returned as the address of its first slot and the
    list of the functions it points at, in the same address form the
    rest of rcr uses.

    A run of pointers is not always a vtable: a table of strings has
    the same shape, because the strings live in the code section in
    this build.  When the list of known functions is given, a slot
    that points at something which is not one of them is not a
    virtual function, and the run is not a vtable.
    """
    import struct
    data = image.image
    base = image.base

    wide = image.arch not in ("x86", "arm", "armv7", "armv7s", "i386")
    pointer_size = 8 if wide else 4
    pointer_format = "<Q" if wide else "<I"
    thumb = image.arch in ("arm", "armv7", "armv7s", "thumb", "thumbv7")

    # Where the code is.  A vtable slot holds the address of the
    # function it points at, on every width.
    text_ranges = [(s.va, s.va + s.vsize)
                   for s in image.sections if s.executable]

    def into_text(value: int) -> bool:
        # On ARM the low bit of a function pointer says whether the
        # function is Thumb code, so it is not part of the address.
        address = value & ~1 if thumb else value
        return any(start <= address < end for start, end in text_ranges)

    def is_function(value: int) -> bool:
        """Whether a slot holds the address of a known function.

        A table of strings has the same shape as a vtable, and the
        only way to tell them apart is to look at what the pointers
        name.  When the list of functions is not known, every pointer
        into the code counts.
        """
        address = value & ~1 if thumb else value
        if known_functions is None:
            return True
        return address in known_functions

    runs: list[tuple[int, list[int]]] = []
    for section in image.sections:
        if section.executable:
            continue
        start = section.va - base
        blob = data[start:start + section.vsize]
        cursor = 0
        run = 0
        while cursor + pointer_size <= len(blob):
            value = struct.unpack_from(pointer_format, blob, cursor)[0]
            if into_text(value) and is_function(value):
                run += 1
                cursor += pointer_size
                continue
            if run >= 3:
                runs.append((start + cursor - run * pointer_size,
                             _read_slots(data, base,
                                         start + cursor - run * pointer_size,
                                         run, pointer_size, pointer_format,
                                         thumb)))
            run = 0
            cursor += pointer_size
        if run >= 3:
            runs.append((start + len(blob) - run * pointer_size,
                         _read_slots(data, base,
                                     start + len(blob) - run * pointer_size,
                                     run, pointer_size, pointer_format,
                                     thumb)))

    if log is not None:
        log.step("target: %d vtable runs, %d slots"
                 % (len(runs), sum(len(slots) for _, slots in runs)))
    return runs


def _read_slots(data: bytes, base: int, slot_rva: int, run: int,
                pointer_size: int, pointer_format: str,
                thumb: bool) -> list[int]:
    """The functions a run of vtable slots points at.

    A slot holds the address of the function it points at, and that
    address is given the way the rest of rcr gives it: as the address
    in the image.  On ARM the low bit -- which says whether the
    function is Thumb code -- is masked away.
    """
    slots = []
    for index in range(run):
        value = struct.unpack_from(pointer_format, data,
                                    slot_rva + index * pointer_size)[0]
        if thumb:
            value &= ~1
        slots.append(value & 0xFFFFFFFF)
    return slots


def transfer_vtable_runs(conn: sqlite3.Connection,
                          donor: Donor,
                          runs: list[tuple[int, list[int]]],
                          target_strings: dict[str, set[str]],
                          log: Any = None,
                          target_names: dict[str, str] | None = None,
                          ) -> dict[str, Any]:
    """Name the target's virtual functions without any RTTI.

    The donor knows every class and the functions in its vtable.  The
    target has vtables but no class names.  The two are put together
    in one of two ways.

    By the literals: a target function that mentions ``options.music``
    and a donor function that mentions it too are the same function,
    and that pins the target's slot to the donor's slot.

    By a name that is already known: the literal transfer names some
    of the target's functions before the vtables are read, and a named
    function says which class it belongs to, because the donor knows
    which class each of its functions is in.

    Once one slot of a class is pinned, the rest of the class follows,
    because the slots are in the same order in both builds.

    A class is only used when the literals actually pin it.  A class
    whose literals do not line up is left alone: a wrong name is
    worse than a missing one.
    """
    if log is not None:
        log.step("matching %d vtable runs against %d donor classes"
                 % (len(runs), len(donor.vtables)))

    # The donor's classes, by the literals their functions mention.
    matches: list[SlotMatch] = []
    stats = collections.Counter()
    named_classes = 0

    # The donor's classes, by the name of their functions.  A target
    # function that is already named says which class it is in.
    donor_class_of_name: dict[str, list[tuple[str, int]]] = {}
    if target_names:
        for cls, donor_slots in donor.vtables.items():
            for index, donor_addr in enumerate(donor_slots):
                function = donor.functions.get(donor_addr)
                if function is None:
                    continue
                donor_class_of_name.setdefault(
                    function.name, []).append((cls, index))
        if log is not None:
            log.step("  %d donor methods are known by name"
                     % len(donor_class_of_name))

    # The donor's classes, by the scope of the names they hold.
    #
    # A name says two things: which method the function is, and which
    # class it belongs to.  "UICustomRenderer::update" is the method
    # "update" of the class "UICustomRenderer" or of one of its
    # subclasses.  The scope therefore puts a target run into a
    # family of donor classes.
    #
    # This is only used to break a tie.  A run of pointers is not
    # always a vtable: a table of three callbacks has the same shape
    # as a three slot vtable, and matching it to a class would put
    # the wrong name on every function in it.  So the scope narrows
    # the candidates but never accepts a match on its own.
    family_of_scope: dict[str, list[str]] = {}
    for cls in donor.vtables:
        scopes = {cls}
        # A class whose name holds a scope, such as
        # "BackgroundQueue::Job", is also part of the family of the
        # outer name.
        scopes.add(cls.split("::")[0])
        for scope in scopes:
            family_of_scope.setdefault(scope, []).append(cls)
    if log is not None:
        log.step("  %d scopes name a family of donor classes"
                 % len(family_of_scope))

    # The classes a decompilation export names, with the address of
    # each of their methods.  A class here is not necessarily a class
    # with a vtable, so it cannot be used to name a run's slots; but
    # it says which class a named function belongs to, which is what
    # pins a run.
    donor_class_of_export_name: dict[str, list[tuple[str, int]]] = {}
    if target_names and donor.classes:
        for cls, addresses in donor.classes.items():
            for index, donor_addr in enumerate(addresses):
                function = donor.functions.get(donor_addr)
                if function is None:
                    continue
                donor_class_of_export_name.setdefault(
                    function.name, []).append((cls, index))
        if log is not None:
            log.step("  %d export methods are known by name"
                     % len(donor_class_of_export_name))

    # The export's class of a vtable class: the two name the same
    # class, and the export's name is the better one because it holds
    # the scope.  The two are put together by the methods they share.
    export_of_vtable: dict[str, str] = {}
    if donor.classes:
        # The methods of each vtable class, by address.
        methods_of = {}
        for cls, slots in donor.vtables.items():
            methods_of[cls] = set(slots)
        # The methods of each export class, by address.
        for cls, addresses in donor.classes.items():
            shared = collections.Counter()
            for address in addresses:
                for vtable_cls, slots in methods_of.items():
                    if address in slots:
                        shared[vtable_cls] += 1
            if not shared:
                continue
            best, count = shared.most_common(1)[0]
            # The class has to share most of the vtable's methods, so
            # that the two really are the same class.
            if count * 2 >= len(methods_of[best]):
                export_of_vtable.setdefault(best, cls)
        if log is not None:
            log.step("  %d vtable classes have a name from the export"
                     % len(export_of_vtable))

    for run_index, (slot_rva, slots) in enumerate(runs):
        if run_index % 200 == 0 and log is not None:
            log.progress("vtable runs", run_index + 1, len(runs), every=200)

        # A vtable holds each method once, so a run that holds the
        # same address twice is not a vtable.  It is some other table
        # of pointers: a list of callbacks, a table of default
        # implementations, or a jump table.  Naming it would put the
        # wrong name on every function in it, so it is left alone.
        if len(set(slots)) != len(slots):
            stats["not_a_vtable"] += 1
            continue

        # What do this run's functions mention?  The position in the
        # run matters, because the two slot lists are in the same
        # order and the offset between them is what is worked out.
        run_literals: dict[int, set[str]] = {}
        slot_position: dict[int, int] = {}
        for position, address in enumerate(slots):
            literals = target_strings.get("%08x" % address)
            if literals:
                run_literals[address] = literals
                slot_position[address] = position

        # The functions of this run that are already named.
        run_names: dict[int, str] = {}
        if target_names:
            for position, address in enumerate(slots):
                name = target_names.get("%08x" % address)
                if name:
                    run_names[address] = name
                    slot_position.setdefault(address, position)

        if not run_literals and not run_names:
            stats["no_literals"] += 1
            continue

        # Which donor class has a function that mentions the same
        # literal?  A literal that only one donor function mentions
        # pins that function.
        #
        # The two slot lists are in the same order, so a shared
        # literal says how far apart the two slots are, and that
        # distance has to be the same for every shared literal.  One
        # shared literal is not enough: the offset it gives may be
        # the wrong one, so the offset that the most literals agree
        # on is used, and it has to have at least two.
        #
        # The two kinds of anchor are counted apart, because they are
        # not equally strong.  A shared literal is circumstantial: the
        # same text is used in more than one place.  A shared *name* is
        # exact: the function is that method of that class.
        candidates: dict[tuple[str, int], int] = {}
        name_candidates: dict[tuple[str, int], int] = {}
        for cls, donor_slots in donor.vtables.items():
            for donor_index, donor_addr in enumerate(donor_slots):
                function = donor.functions.get(donor_addr)
                if function is None or not function.strings:
                    continue
                for address, literals in run_literals.items():
                    shared = literals & function.strings
                    if not shared:
                        continue
                    # The offset between the two lists, from this
                    # pinned slot.
                    offset = donor_index - slot_position[address]
                    key = (cls, offset)
                    candidates[key] = candidates.get(key, 0) + len(shared)

        # A named function says which class it belongs to.  Its name
        # may belong to more than one class, so each one is a
        # candidate, and the offset comes from where the name sits in
        # the donor's class.
        for address, name in run_names.items():
            for cls, donor_index in donor_class_of_name.get(name, ()):
                offset = donor_index - slot_position[address]
                key = (cls, offset)
                name_candidates[key] = name_candidates.get(key, 0) + 1

        # The scope of a name says which family the run is in, even
        # when the method name alone is held by many classes.  This is
        # NOT used to accept a match on its own: a run of pointers is
        # not always a vtable, and a three slot table of callbacks
        # would be matched to a four slot class just as easily as a
        # real vtable would.  The scope only narrows the candidates.
        #
        # The run has to be a vtable of that class before the scope is
        # allowed to accept the match, which is checked below.

        # The best class and offset: the one the most evidence agrees
        # on.  A name counts for more than a literal, because a name
        # says exactly which function it is.
        scored: dict[tuple[str, int], int] = {}
        for key, count in candidates.items():
            scored[key] = scored.get(key, 0) + count
        for key, count in name_candidates.items():
            scored[key] = scored.get(key, 0) + count * 4

        if not scored:
            stats["no_donor_match"] += 1
            continue

        best_key, best_score = max(scored.items(),
                                   key=lambda item: (item[1], item[0][0]))
        cls, offset = best_key

        if offset < 0:
            stats["offset_before_start"] += 1
            continue

        # The evidence has to be good enough to trust the class.
        #
        # A name is exact: the target function *is* that method of
        # that class.  So two names that agree on the class and the
        # offset are enough, and so is one name that no other donor
        # class has, because then there is only one class it could be
        # in.
        #
        # A literal is circumstantial: the same text is used in more
        # than one place.  Two literals that agree on the class and
        # the offset are needed, because one literal on its own can
        # be a coincidence.
        literal_score = candidates.get(best_key, 0)
        name_score = name_candidates.get(best_key, 0)

        # How many donor classes have a method with that name?  A name
        # that only one class has pins the class on its own.
        name_is_unique = False
        if name_score:
            for address, name in run_names.items():
                classes_with_name = donor_class_of_name.get(name, ())
                if not classes_with_name:
                    continue
                # The name has to be the one that fixed the class.
                if any(cls == best_key[0] for cls in classes_with_name) and \
                        len(classes_with_name) == 1:
                    name_is_unique = True
                    break

        # Does the scope of the name say which class it is?  The
        # scope puts the run in a family of donor classes, and the
        # class has to hold the method once for the scope to say
        # which slot it is in.
        scope_matches = False
        for address, name in run_names.items():
            if "::" not in name:
                continue
            scope = name.split("::")[0]
            family = family_of_scope.get(scope, ())
            if best_key[0] not in family:
                continue
            positions = 0
            for donor_addr in donor.vtables[best_key[0]]:
                function = donor.functions.get(donor_addr)
                if function is not None and function.name == name:
                    positions += 1
            if positions == 1:
                scope_matches = True
                break

        if name_score >= 2:
            tier = "two names"
        elif name_score == 1 and name_is_unique:
            tier = "one unique name"
        elif literal_score >= 2 and name_score >= 1:
            tier = "a name and literals"
        elif literal_score >= 2:
            tier = "two literals"
        elif name_score == 1 and scope_matches:
            # One name, and the scope of that name says which class it
            # belongs to.  The class holds that method once, and the
            # run has to be a vtable of that class, which is checked
            # below.
            tier = "the scope of the name"
        else:
            stats["one_anchor"] += 1
            continue

        # The run has to be able to be a vtable of that class.
        #
        # A vtable holds one method of a class in each slot, and no
        # class has the same method twice.  So if the donor's class
        # has the same method at two of the slots that this run
        # covers, the run is not this class's vtable: it is some
        # other table of pointers, and naming it would be wrong.
        #
        # The run does not have to be the whole of the vtable: the
        # slots of a vtable can point at code that the analysis does
        # not know, and the run then stops short.  But it cannot be
        # longer than the class.
        donor_slots = donor.vtables[cls]
        if len(slots) > len(donor_slots):
            stats["not_a_vtable"] += 1
            continue
        matched_names: list[str] = []
        for index in range(len(slots)):
            donor_other = index + offset
            if donor_other < 0 or donor_other >= len(donor_slots):
                break
            function = donor.functions.get(donor_slots[donor_other])
            if function is None:
                continue
            matched_names.append(function.name)
        if len(matched_names) != len(slots):
            # The class does not have a method for every slot of the
            # run, so the run cannot be its vtable.
            stats["not_a_vtable"] += 1
            continue
        # A class can have the same method name twice: a destructor
        # comes in pairs, the one that destroys the object and the one
        # that destroys the base.  So the names are compared with the
        # pair counted once.
        names_without_pairs = []
        for name in matched_names:
            if name.startswith("~") and name in names_without_pairs:
                continue
            names_without_pairs.append(name)
        if len(set(names_without_pairs)) != len(names_without_pairs):
            # The class has the same method twice in the slots this
            # run covers, so the run cannot be its vtable.
            stats["not_a_vtable"] += 1
            continue

        # Check the offset against the other pinned slots in the run.
        # This is not needed to accept the class, because the name
        # anchors already fixed it, but it says how much evidence
        # there is for the slots that are not named.
        anchors = 0
        for address, literals in run_literals.items():
            donor_other = slot_position[address] + offset
            if donor_other < 0 or donor_other >= len(donor.vtables[cls]):
                continue
            function = donor.functions.get(donor.vtables[cls][donor_other])
            if function is None:
                continue
            if literals & function.strings:
                anchors += 1

        # A named function is an anchor too, and a stronger one: the
        # name says exactly which function it is.
        name_anchors = 0
        for address, name in run_names.items():
            donor_other = slot_position[address] + offset
            if donor_other < 0 or donor_other >= len(donor.vtables[cls]):
                continue
            function = donor.functions.get(donor.vtables[cls][donor_other])
            if function is not None and function.name == name:
                anchors += 1
                name_anchors += 1

        # Every name the run already holds has to agree with the
        # donor's method at the same slot.  A table of callbacks holds
        # methods of many classes, and naming it as one class would be
        # wrong.
        #
        # The names are compared as they are, without their scope:
        # the donor's symbol table and the export name the same
        # method in different ways, but the method itself is the same.
        disagreements = 0
        for address, name in run_names.items():
            donor_other = slot_position[address] + offset
            if donor_other < 0 or donor_other >= len(donor.vtables[cls]):
                continue
            function = donor.functions.get(donor.vtables[cls][donor_other])
            if function is None:
                continue
            if function.name.split("::")[-1] != name.split("::")[-1]:
                disagreements += 1
        if disagreements:
            stats["mixed_classes"] += 1
            continue

        named_classes += 1
        stats["named"] += 1

        # The class's name: the export knows it with its scope, and
        # the scope is part of the name of the method.
        export_cls = export_of_vtable.get(cls, "")
        for index, address in enumerate(slots):
            donor_other = index + offset
            if donor_other < 0 or donor_other >= len(donor_slots):
                break
            function = donor.functions.get(donor_slots[donor_other])
            if function is None:
                continue
            literals = run_literals.get(address, set())
            shared = literals & function.strings
            if shared:
                confidence = 0.9
                why = "vtable %s slot %d, %d shared literal(s): %s" % (
                    cls, index, len(shared), ", ".join(sorted(shared)[:3]))
            elif run_names.get(address) and \
                    run_names[address] == function.name:
                confidence = 0.9
                why = ("vtable %s slot %d, the name %s says which method "
                       "it is" % (cls, index, function.name))
            else:
                # The slot is named because the class and the
                # offset are known.  How sure that is depends on
                # what fixed the class: two names are as sure as a
                # name, and one unique name is almost as sure, but
                # two literals are only circumstantial.
                if tier == "two names":
                    confidence = 0.9
                elif tier == "one unique name":
                    confidence = 0.85
                elif tier == "the scope of the name":
                    confidence = 0.8
                elif tier == "a name and literals":
                    confidence = 0.8
                else:
                    confidence = 0.65
                why = ("vtable %s slot %d, the class and the offset are "
                       "fixed by %s" % (cls, index, tier))
            # The method's name, with the class it belongs to.
            method_name = function.name
            if export_cls and "::" not in method_name:
                method_name = "%s::%s" % (export_cls, method_name)
            matches.append(SlotMatch(
                cls=export_cls or cls, slot=index, addr="%08x" % address,
                donor_addr=donor_slots[donor_other],
                donor_name=method_name, donor_mangled=function.mangled,
                offset=offset, confidence=confidence, why=why))
        continue

    if log is not None:
        log.step("writing %d vtable slot matches" % len(matches))
    conn.executemany(
        "INSERT OR REPLACE INTO vtable_slots"
        "(cls, slot, addr, donor_addr, donor_name, donor_mangled, offset, "
        "confidence, why, promoted) VALUES(?,?,?,?,?,?,?,?,?,0)",
        [(m.cls, m.slot, m.addr, "%08x" % m.donor_addr, m.donor_name,
          m.donor_mangled, m.offset, m.confidence, m.why) for m in matches])
    conn.commit()
    for match in matches:
        cls, method = namelib.split_name(match.donor_name)
        namelib.record(conn, match.addr, match.donor_name, "android:vtable",
                       match.confidence, match.why, cls, method)
    conn.commit()
    named = {m.addr for m in matches}
    if log is not None:
        log.step("vtable transfer named %d distinct target functions"
                 % len(named))
    return {
        "runs": len(runs),
        "classes": named_classes,
        "matches": len(matches),
        "distinct_functions": len(named),
        "stats": dict(stats),
    }


def msvc_class_name(raw: str) -> str:
    """The class name out of an MSVC type descriptor name.

    ``.?AVFoo@Bar@@`` is ``Bar::Foo``.  The name is in reverse scope
    order, and the parts inside a template are decorated, so they are
    simplified: ``?$vector@H@std@@`` becomes ``vector``.
    """
    if not raw:
        return ""
    text = raw
    if text.startswith(".?A"):
        text = text[3:]
    elif text.startswith(".?AU"):
        text = text[4:]
    if text.endswith("@@"):
        text = text[:-2]
    parts = [part for part in text.split("@") if part]
    # Drop the leading ``V``/``U``/``W``/``T``/``4`` class-kind marker.
    if parts and parts[0] and parts[0][0] in "VUWT4" and len(parts[0]) > 1:
        parts[0] = parts[0][1:]
    out = []
    for part in parts:
        # A template part is ``?$name@args@``; only the name is useful.
        if part.startswith("?$"):
            part = part[2:]
            cut = part.find("@")
            if cut >= 0:
                part = part[:cut]
        # A lambda or an unnamed type has no name worth keeping.
        if part.startswith("?") or not part:
            continue
        out.append(part)
    return "::".join(reversed(out))


def _offset_candidates(target: list[int], donor: list[int]) -> list[int]:
    """The offsets that could line the two slot lists up.

    The two ABIs do not agree on how many destructor slots a vtable
    starts with: Itanium writes the complete object destructor and the
    deleting destructor, MSVC writes one.  A class can also gain or
    lose a virtual function between two releases, so a few offsets have
    to be tried rather than one.
    """
    limit = min(6, max(1, len(donor) - len(target) + 3))
    return list(range(0, limit + 1))


def transfer_vtables(conn: sqlite3.Connection,
                     donor: Donor,
                     target: dict[str, list[int]],
                     target_strings: dict[str, set[str]],
                     min_anchors: int = 1,
                     log: Any = None) -> dict[str, Any]:
    """Name the target's virtual functions from the donor's vtables.

    The offset between the two slot lists is worked out per class, from
    the literals the two functions share: a function that mentions
    ``options.music`` in the target and in the donor is the same
    function, and that pins the offset for the whole class.
    """
    common = sorted(set(target) & set(donor.vtables))
    matches: list[SlotMatch] = []
    stats = collections.Counter()
    anchors_by_class: dict[str, int] = {}
    if log is not None:
        log.step("aligning %d shared vtable classes" % len(common))

    for class_index, cls in enumerate(common):
        target_slots = target[cls]
        donor_slots = donor.vtables[cls]
        best_offset = None
        best_anchors = 0
        for offset in _offset_candidates(target_slots, donor_slots):
            anchors = 0
            for index, addr in enumerate(target_slots):
                donor_index = index + offset
                if donor_index >= len(donor_slots):
                    break
                donor_addr = donor_slots[donor_index]
                function = donor.functions.get(donor_addr)
                if function is None or not function.strings:
                    continue
                shared = target_strings.get("%08x" % addr, set()) & function.strings
                if shared:
                    anchors += 1
            if anchors > best_anchors:
                best_anchors = anchors
                best_offset = offset
        if best_offset is None:
            stats["no_anchor"] += 1
            continue
        anchors_by_class[cls] = best_anchors
        stats["anchored_%d" % min(best_anchors, 3)] += 1

        for index, addr in enumerate(target_slots):
            donor_index = index + best_offset
            if donor_index >= len(donor_slots):
                break
            donor_addr = donor_slots[donor_index]
            function = donor.functions.get(donor_addr)
            if function is None:
                continue
            shared = target_strings.get("%08x" % addr, set()) & function.strings
            if shared:
                confidence = 0.95
                why = "vtable %s slot %d, %d shared literal(s): %s" % (
                    cls, index, len(shared), ", ".join(sorted(shared)[:3]))
            elif best_anchors:
                confidence = 0.6
                why = "vtable %s slot %d, offset %d fixed by %d anchored slot(s)" % (
                    cls, index, best_offset, best_anchors)
            else:
                continue
            matches.append(SlotMatch(
                cls=cls, slot=index, addr="%08x" % addr,
                donor_addr=donor_addr, donor_name=function.name,
                donor_mangled=function.mangled, offset=best_offset,
                confidence=confidence, why=why))
        if log is not None:
            log.progress("vtable alignment", class_index + 1, len(common),
                         every=100,
                         extra="%d matches, %d anchored classes"
                               % (len(matches), sum(1 for v in anchors_by_class.values() if v)))

    if log is not None:
        log.step("writing %d vtable slot matches" % len(matches))
    conn.executemany(
        "INSERT OR REPLACE INTO vtable_slots"
        "(cls, slot, addr, donor_addr, donor_name, donor_mangled, offset, "
        "confidence, why, promoted) VALUES(?,?,?,?,?,?,?,?,?,0)",
        [(m.cls, m.slot, m.addr, "%08x" % m.donor_addr, m.donor_name,
          m.donor_mangled, m.offset, m.confidence, m.why) for m in matches])
    conn.commit()
    for match in matches:
        cls, method = namelib.split_name(match.donor_name)
        namelib.record(conn, match.addr, match.donor_name, "android:vtable",
                       match.confidence, match.why, cls, method)
    conn.commit()
    named = {m.addr for m in matches}
    if log is not None:
        log.step("vtable transfer named %d distinct target functions" % len(named))
    return {
        "classes": len(common),
        "matches": len(matches),
        "distinct_functions": len(named),
        "anchored_classes": sum(1 for value in anchors_by_class.values() if value),
        "stats": dict(stats),
    }


# --- literal transfer ---------------------------------------------------------------

def transfer_literals(conn: sqlite3.Connection,
                      donor: Donor,
                      target_strings: dict[str, set[str]]) -> dict[str, Any]:
    """Name target functions from the literals they alone use.

    A literal that only one function in the target mentions, and that
    one donor function mentions too, names that function.
    """
    # How many target functions mention each literal.
    counts = collections.Counter()
    for literals in target_strings.values():
        for literal in literals:
            counts[literal] += 1

    stats = collections.Counter()
    matches: list[tuple[str, str, float, str, str, str]] = []
    for literal, donor_addrs in donor.string_functions.items():
        if counts.get(literal, 0) != 1:
            continue
        if len(donor_addrs) != 1:
            continue
        donor_addr = next(iter(donor_addrs))
        function = donor.functions.get(donor_addr)
        if function is None:
            continue
        for addr, literals in target_strings.items():
            if literal not in literals:
                continue
            cls, method = namelib.split_name(function.name)
            matches.append((addr, function.name, 0.9,
                            "literal %r used by this function alone" % literal,
                            cls, method))
            stats["named"] += 1
            break
    conn.executemany(
        "INSERT INTO name_evidence(addr, name, source, confidence, cls, method, "
        "why, created_at) VALUES(?,?,?,?,?,?,?,?) "
        "ON CONFLICT(addr, name, source) DO UPDATE SET "
        "confidence = MAX(name_evidence.confidence, excluded.confidence), "
        "why = excluded.why",
        [(addr, name, "android:literal", confidence, cls, method, why, time.time())
         for addr, name, confidence, why, cls, method in matches])
    conn.commit()
    return {"named": stats["named"], "literals": len(counts)}


def transfer_literal_sets(conn: sqlite3.Connection,
                          donor: Donor,
                          target_strings: dict[str, set[str]]) -> dict[str, Any]:
    """Name target functions from the whole set of literals they use.

    The transfer above needs a literal that only one function on each
    side mentions.  That is a narrow rule: a literal that a few
    functions share names none of them.

    But a function that mentions the *same set* of literals as a
    donor function is that donor function, even when each of the
    literals is shared with others.  The set is the evidence, not
    one item of it.  The match has to be one to one on both sides,
    because otherwise the set does not say which function it is.
    """
    # The donor's functions, by the set of literals they mention.
    donor_by_set: dict[frozenset[str], list[int]] = collections.defaultdict(list)
    for address, function in donor.functions.items():
        if function.strings:
            donor_by_set[frozenset(function.strings)].append(address)

    # The target's functions, by the same.
    target_by_set: dict[frozenset[str], list[str]] = collections.defaultdict(list)
    for addr, literals in target_strings.items():
        if literals:
            target_by_set[frozenset(literals)].append(addr)

    stats = collections.Counter()
    matches: list[tuple[str, str, float, str, str, str]] = []
    for literals, target_addrs in target_by_set.items():
        donor_addrs = donor_by_set.get(literals)
        if not donor_addrs:
            continue
        # The set has to name one function on each side, otherwise it
        # does not say which function it is.
        if len(donor_addrs) != 1 or len(target_addrs) != 1:
            stats["ambiguous"] += 1
            continue
        donor_addr = donor_addrs[0]
        function = donor.functions.get(donor_addr)
        if function is None:
            continue
        addr = target_addrs[0]
        cls, method = namelib.split_name(function.name)
        matches.append((addr, function.name, 0.85,
                        "the same %d literal(s) as the donor's function: %s"
                        % (len(literals), ", ".join(sorted(literals)[:3])),
                        cls, method))
        stats["named"] += 1

    conn.executemany(
        "INSERT INTO name_evidence(addr, name, source, confidence, cls, method, "
        "why, created_at) VALUES(?,?,?,?,?,?,?,?) "
        "ON CONFLICT(addr, name, source) DO UPDATE SET "
        "confidence = MAX(name_evidence.confidence, excluded.confidence), "
        "why = excluded.why",
        [(addr, name, "android:litset", confidence, cls, method, why, time.time())
         for addr, name, confidence, why, cls, method in matches])
    conn.commit()
    return {"named": stats["named"], "ambiguous": stats["ambiguous"],
            "sets": len(target_by_set)}


def target_function_strings(conn: sqlite3.Connection) -> dict[str, set[str]]:
    """Every literal each target function mentions."""
    out: dict[str, set[str]] = {}
    for addr, raw in conn.execute(
            "SELECT addr, strings FROM funcs WHERE kind='code'"):
        try:
            values = json.loads(raw or "[]")
        except ValueError:
            values = []
        if values:
            out["%08x" % int(addr, 16)] = set(values)
    return out


def target_function_names(conn: sqlite3.Connection) -> dict[str, str]:
    """Every target function that has a real name.

    The name comes from the evidence table, because that is where the
    donor's names are written, and only the names that are real are
    used: a temporary name says nothing about which class a function
    belongs to.
    """
    out: dict[str, str] = {}
    rows = conn.execute(
        "SELECT addr, name FROM funcs WHERE kind='code' AND name_kind='real' "
        "AND name IS NOT NULL AND name != ''")
    for addr, name in rows:
        if not name or not addr:
            continue
        out["%08x" % int(addr, 16)] = name
    return out
