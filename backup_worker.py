"""One-shot local backup verification/recovery process.

No active session, remote endpoints, raw credential output or persistent
worker. A process lifetime boundary is NOT an OS sandbox or hardware key
isolation. The caller's passphrase also exists in parent memory.
"""
import json
import multiprocessing
from pathlib import Path

TIMEOUT=30
MAX_REPLY=512


def _work(conn,source,password,destination):
    from vault import SecureVault
    try:
        result=SecureVault.verify_backup(source,password,destination)
        reply={"ok":True,"entry_count":result["entry_count"],"restored":result["restored"]}
    except (OSError,ValueError,TypeError,RuntimeError,MemoryError):
        reply={"ok":False}
    try:
        conn.send_bytes(json.dumps(reply,separators=(",",":")).encode("ascii"))
    finally:
        conn.close()


def verify_in_worker(source,password,destination=None):
    """Return only aggregate count and restore status; fail closed on timeout.

    A timed-out restore may already have published a new encrypted copy.
    Never delete output on uncertainty. No password in argv or environment.
    """
    if not isinstance(password,str) or len(password)>1024:
        raise ValueError("Invalid passphrase")
    source=str(Path(source).absolute())
    destination=None if destination is None else str(Path(destination).absolute())
    ctx=multiprocessing.get_context("spawn")
    reader,writer=ctx.Pipe(duplex=False)
    process=ctx.Process(target=_work,args=(writer,source,password,destination),daemon=True)
    started=False
    try:
        process.start()
        started=True
        writer.close()
        if not reader.poll(TIMEOUT):
            raise ValueError("Backup worker timed out; inspect any new output")
        try:
            reply=json.loads(reader.recv_bytes(MAX_REPLY).decode("ascii"))
        except (EOFError,OSError,UnicodeError,ValueError) as exc:
            raise ValueError("Backup worker response unavailable") from exc
        process.join(2)
        if process.exitcode!=0:
            raise ValueError("Backup worker did not exit cleanly")
        if not isinstance(reply,dict) or set(reply)!={"ok","entry_count","restored"} or reply["ok"] is not True:
            raise ValueError("Backup not authenticated or restored")
        if type(reply["entry_count"]) is not int or not 0<=reply["entry_count"]<=16*1024*1024 or reply["restored"] is not (destination is not None):
            raise ValueError("Invalid backup worker response")
        return {"entry_count":reply["entry_count"],"restored":reply["restored"]}
    finally:
        reader.close()
        writer.close()
        if started:
            if process.is_alive():
                process.terminate()
                process.join(2)
            if process.is_alive():
                process.kill()
                process.join()
            process.close()
