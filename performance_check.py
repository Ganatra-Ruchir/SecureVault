"""Reproducible synthetic capacity check at supported input limits."""
import json
import tempfile
import time
import tracemalloc
from pathlib import Path
from datetime import datetime,timedelta,timezone
from forensic_engine import analyze_file,correlate,MAX_FILE,MAX_EVENTS
from case_intelligence import analyze_flows


def run():
    start=datetime(2026,1,1,tzinfo=timezone.utc)
    ts=lambda i:(start+timedelta(seconds=i)).isoformat()
    events=[{"id":f"e-{i}","timestamp":ts(i),"kind":"observation","actor":f"actor-{i%100}",
             "asset":f"asset-{i%73}","source":"synthetic"} for i in range(MAX_EVENTS)]
    flows=[{"id":f"f-{i}","timestamp":ts(i),"device":"synthetic-device","protocol":"tcp",
            "bytes":1000+i%7,"source":"synthetic"} for i in range(MAX_EVENTS)]
    result={}
    def measure(label,fn):
        begin=time.perf_counter()
        value=fn()
        elapsed=time.perf_counter()-begin
        tracemalloc.start()
        begin=time.perf_counter()
        fn()
        traced_elapsed=time.perf_counter()-begin
        _,peak=tracemalloc.get_traced_memory()
        tracemalloc.stop()
        result[label]={"seconds":round(elapsed,4),"traced_seconds":round(traced_elapsed,4),"peak_python_bytes":peak}
        return value
    with tempfile.TemporaryDirectory() as tmp:
        p=Path(tmp)/"synthetic.bin"
        p.write_bytes(bytes(range(256))*(MAX_FILE//256))
        assert measure("8_mib_file",lambda:analyze_file(p))["size"]==MAX_FILE
        assert len(measure("2000_events",lambda:correlate(events))["timeline"])==MAX_EVENTS
        assert len(measure("2000_flows",lambda:analyze_flows(flows))["rows"])==MAX_EVENTS
    return {"synthetic_limits":result,"limitations":"Single CI runner; normal and traced timings use separate runs, Python tracked allocations only; not whole-process RSS or GUI latency."}


if __name__=="__main__":
    print(json.dumps(run(),indent=2))
