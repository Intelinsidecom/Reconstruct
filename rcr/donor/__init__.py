"""Donors: builds of the same game that still carry names.

A donor is another build of the same code base whose symbol table
survived.  Its job is to answer one question: what is this function
called?  Everything else it knows is a bonus.

The Android build is the best donor this project has.  Its dynamic
symbol table holds every function the compiler emitted that was not
hidden, all of them mangled in the Itanium ABI, and its ``_ZTV``
symbols mark every vtable.  The Windows build of the same game shipped
without a usable PDB, so the Android names are often the only real names
that exist for this code.
"""

from __future__ import annotations

from .android import Donor, DonorFunction, load_donor, transfer_literals, \
    transfer_vtables

__all__ = ["Donor", "DonorFunction", "load_donor", "transfer_literals",
           "transfer_vtables"]
