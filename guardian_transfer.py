"""Explicit encrypted snapshot exchange, not automatic synchronization."""
import sqlite3
import tempfile
from pathlib import Path
from guardian_documents import transform,digest,publish_copy
from guardian_witness import verify_checkpoint

MAX_DB=512*1024*1024

def check(connection):
    connection.execute("PRAGMA trusted_schema=OFF")
    tables={r[0] for r in connection.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
    if not {"guardian_header_v1","guardian_records_v1"}<=tables:
        raise ValueError("Not a Guardian native database")
    if connection.execute("PRAGMA quick_check(1)").fetchone()!=("ok",):
        raise ValueError("Database structural check failed")
    row=connection.execute("SELECT vault_id FROM guardian_header_v1 WHERE singleton=1 AND length(vault_id)=16").fetchone()
    if row is None or not isinstance(row[0],bytes):
        raise ValueError("Missing vault identity")
    return row[0].hex()

def snapshot(source,destination):
    src,dst=Path(source),Path(destination)
    if src.is_symlink() or not src.is_file() or not 1<=src.stat().st_size<=MAX_DB:
        raise ValueError("Use a bounded regular native database")
    if dst.exists() or dst.is_symlink() or not dst.parent.is_dir():
        raise ValueError("Destination must be absent")
    with tempfile.TemporaryDirectory(prefix=".guardian-snapshot-",dir=dst.parent) as tmp:
        stage=Path(tmp)/"snapshot.sqlite"
        reader=sqlite3.connect(src.resolve().as_uri()+"?mode=ro",uri=True,timeout=5)
        writer=sqlite3.connect(stage)
        try:
            vault_id=check(reader)
            if reader.execute("PRAGMA page_count").fetchone()[0]*reader.execute("PRAGMA page_size").fetchone()[0]>MAX_DB:
                raise ValueError("Snapshot exceeds limit")
            reader.backup(writer)
            if check(writer)!=vault_id:raise ValueError("Snapshot identity changed")
        finally:
            writer.close()
            reader.close()
        if stage.stat().st_size>MAX_DB:raise ValueError("Snapshot exceeds limit")
        publish_copy(stage,dst)
    return {"vault_id":vault_id,"sha256":digest(dst),"bytes":dst.stat().st_size}

def export_snapshot(source,archive,*,binary,binary_sha256,recipient,private_directory):
    with tempfile.TemporaryDirectory(prefix=".guardian-transfer-",dir=private_directory) as tmp:
        stage=Path(tmp)/"snapshot.sqlite"
        metadata=snapshot(source,stage)
        transform(binary,binary_sha256,stage,archive,recipient=recipient)
        return {**metadata,"archive_sha256":digest(archive)}

def import_snapshot(archive,destination,*,binary,binary_sha256,identity,private_directory,
                    witness_key,signature,expected_vault_id,sequence,snapshot_sha256,parent_sha256,
                    trusted_sequence,trusted_snapshot):
    dst=Path(destination)
    if dst.exists() or dst.is_symlink():raise ValueError("Use a separate absent destination")
    with tempfile.TemporaryDirectory(prefix=".guardian-transfer-",dir=private_directory) as tmp:
        stage=Path(tmp)/"incoming.sqlite"
        transform(binary,binary_sha256,archive,stage,identity=identity)
        if not 1<=stage.stat().st_size<=MAX_DB:raise ValueError("Unsupported snapshot size")
        actual=digest(stage)
        result=verify_checkpoint(witness_key,signature,expected_vault_id,sequence,snapshot_sha256,parent_sha256,
                                 trusted_sequence=trusted_sequence,trusted_snapshot=trusted_snapshot,actual_snapshot=actual)
        if result not in ("current","next"):raise ValueError("Checkpoint rejected: "+result)
        connection=sqlite3.connect(stage.resolve().as_uri()+"?mode=ro",uri=True)
        try:
            if check(connection)!=expected_vault_id:raise ValueError("Vault identity differs")
        finally:connection.close()
        publish_copy(stage,dst)
    return {"status":result,"sha256":actual,"sequence":sequence}
