"""Read-only authentication and archival preservation, not semantic conversion."""
from pathlib import Path
from guardian_documents import digest,transform
import document_safe,emergency_kit,case_archive,nexus_history,sentinel_cases,integrity,casebook
from vault import SecureVault,MAGIC,MAGIC_V3

FORMATS=(
    (document_safe.MAGIC,"document",document_safe.verify),
    (emergency_kit.MAGIC,"emergency-kit",emergency_kit.inspect_kit),
    (case_archive.MAGIC,"case",case_archive.open_case),
    (nexus_history.MAGIC,"nexus-history",nexus_history.open_history),
    (sentinel_cases.MAGIC,"incident-case",sentinel_cases.open_case),
    (integrity.MAGIC,"integrity-baseline",integrity.open_baseline),
    (casebook.MAGIC,"casebook",casebook.open_book),
)

def authenticate(source,password,legacy_salt=None):
    path=Path(source)
    if path.is_symlink() or not path.is_file() or not 1<=path.stat().st_size<=64*1024*1024:
        raise ValueError("Use a bounded regular legacy file")
    before=digest(path)
    with path.open("rb") as f:prefix=f.read(32)
    for magic,label,reader in FORMATS:
        if prefix.startswith(magic):
            reader(path,password)
            break
    else:
        if prefix.startswith((MAGIC,MAGIC_V3)):
            label="SV2-credentials" if prefix.startswith(MAGIC) else "SV3-credentials"
        elif legacy_salt is not None:label="legacy-credentials"
        else:raise ValueError("Unknown format or missing legacy salt")
        vault=SecureVault(path,legacy_salt or Path("vault.salt"))
        try:
            if not vault.unlock(password,create=False):raise ValueError("Credential authentication failed")
        finally:vault.lock()
    if digest(path)!=before:raise ValueError("Source changed during authentication")
    return {"format":label,"sha256":before,"status":"authenticated"}

def preserve(source,password,destination,*,binary,binary_sha256,recipient,legacy_salt=None):
    result=authenticate(source,password,legacy_salt)
    if result["format"]=="legacy-credentials":
        raise ValueError("Use native credential migration with the original salt")
    transform(binary,binary_sha256,source,destination,recipient=recipient)
    if digest(source)!=result["sha256"]:
        raise ValueError("Source changed during archival copy; do not rely on destination")
    return {**result,"archive_sha256":digest(destination),"limitation":"Retain legacy passphrase; not semantic native import."}
