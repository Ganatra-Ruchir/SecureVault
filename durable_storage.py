"""Shared file publication primitive for explicit local output.

A successful file flush is not a guarantee of hardware power-loss survival.
On POSIX also flush the containing directory; Windows has no portable
directory fsync here. After publication, errors are explicitly uncertain,
never described as a rollback. No arbitrary deletion or source modification.
"""
import os
import tempfile
from pathlib import Path


class PublicationUncertain(OSError):
    """Destination may have changed; reopen and authenticate before retrying."""


def sync_parent(destination):
    if os.name!="posix":
        return
    fd=os.open(Path(destination).parent,os.O_RDONLY|getattr(os,"O_DIRECTORY",0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(destination,data,*,create=True,prefix=".svx-"):
    destination=Path(destination)
    fd,name=tempfile.mkstemp(prefix=prefix,dir=destination.parent)
    published=False
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if create:
            os.link(name,destination)
        else:
            os.replace(name,destination)
        published=True
        try:
            if create:
                os.unlink(name)
            sync_parent(destination)
        except OSError as exc:
            raise PublicationUncertain("Output published; durability or cleanup not confirmed. Inspect before retrying.") from exc
    finally:
        # Before publication, preserve the original error on best-effort
        # cleanup. After publication, cleanup errors were reported above.
        if not published:
            try:
                os.unlink(name)
            except OSError:
                pass
