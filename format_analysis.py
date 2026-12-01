"""Bounded header/structure analysis; never unpack, execute or expose payloads."""
import struct
import zlib


def inspect_structure(data):
    """Return format-specific derived metadata only. Not a full parser."""
    n=len(data)
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        pos=8;count=0;bad=0;ended=False;header=None
        while pos+12<=n and count<4096:
            size=int.from_bytes(data[pos:pos+4],"big")
            tag=data[pos+4:pos+8]
            end=pos+12+size
            if end>n:
                break
            count+=1
            crc=zlib.crc32(data[pos+4:end-4])&0xffffffff
            if crc!=int.from_bytes(data[end-4:end],"big"):
                bad+=1
            if count==1 and tag==b"IHDR" and size==13:
                w,h=struct.unpack(">II",data[pos+8:pos+16])
                header={"width":w,"height":h,"bit_depth":data[pos+16]}
            pos=end
            if tag==b"IEND":
                ended=size==0
                break
        return {"format":"PNG","header":header,"chunks_checked":count,
                "crc_mismatches":bad,"end_marker_seen":ended,"trailing_bytes":n-pos,
                "limit_reached":count>=4096 and not ended}
    if data.startswith(b"SQLite format 3\x00"):
        if n<100:
            return {"format":"SQLite","header_complete":False}
        size=int.from_bytes(data[16:18],"big")
        size=65536 if size==1 else size
        return {"format":"SQLite","header_complete":True,"page_size":size,
                "page_size_valid":512<=size<=65536 and size&(size-1)==0,
                "declared_pages":int.from_bytes(data[28:32],"big"),
                "format_read_version":data[19]}
    if n>=12 and data[:4]==b"RIFF" and data[8:12]==b"WAVE":
        declared=int.from_bytes(data[4:8],"little")+8
        pos=12;count=0;audio=None
        while pos+8<=n and count<4096:
            size=int.from_bytes(data[pos+4:pos+8],"little")
            end=pos+8+size+(size%2)
            if end>n:
                break
            count+=1
            if data[pos:pos+4]==b"fmt " and size>=16 and audio is None:
                codec,channels,rate,_,_,bits=struct.unpack("<HHIIHH",data[pos+8:pos+24])
                audio={"codec":codec,"channels":channels,"sample_rate":rate,"bits_per_sample":bits}
            pos=end
        return {"format":"WAVE","declared_size":declared,"size_matches":declared==n,
                "chunks_checked":count,"audio_header":audio,"unparsed_bytes":n-pos}
    if data.startswith((b"GIF87a",b"GIF89a")):
        return {"format":"GIF","header_complete":n>=13,
                "width":int.from_bytes(data[6:8],"little") if n>=13 else None,
                "height":int.from_bytes(data[8:10],"little") if n>=13 else None}
    if data.startswith(b"%PDF-"):
        # Fixed bounded header only; no PDF parsing, decompression or strings.
        version=data[5:8]
        return {"format":"PDF","version":version.decode("ascii") if len(version)==3 and version[:1] in b"12" and version[1:2]==b"." and version[2:3] in b"0123456789" else "unknown"}
    if data.startswith(b"PK\x03\x04"):
        # Inspect only a fixed-size end record, never filenames or members.
        end=data.rfind(b"PK\x05\x06",max(0,n-65557))
        valid=end>=0 and end+22<=n
        if valid:
            comment=int.from_bytes(data[end+20:end+22],"little")
            valid=end+22+comment==n
        return {"format":"ZIP","end_record_candidate":valid,
                "declared_member_count":int.from_bytes(data[end+10:end+12],"little") if valid else None,
                "zip64_or_spanned_not_validated":True}
    if data.startswith(b"\x1f\x8b"):
        return {"format":"GZIP","header_complete":n>=10,"compression_method":data[2] if n>=10 else None}
    if data.startswith(b"BM"):
        if n<26:
            return {"format":"BMP","header_complete":False}
        declared=int.from_bytes(data[2:6],"little")
        offset=int.from_bytes(data[10:14],"little")
        dib=int.from_bytes(data[14:18],"little")
        return {"format":"BMP","header_complete":True,"declared_size_matches":declared==n,
                "dib_header_size":dib,"pixel_offset_in_bounds":14<=offset<=n,
                "dib_fits":dib>=12 and 14+dib<=n}
    if data.startswith((b"II*\x00",b"MM\x00*")):
        if n<8:
            return {"format":"TIFF","header_complete":False}
        order="little" if data[:2]==b"II" else "big"
        offset=int.from_bytes(data[4:8],order)
        return {"format":"TIFF","header_complete":True,"byte_order":order,
                "first_directory_in_bounds":8<=offset<=n-2}
    if n>=12 and data[:4]==b"RIFF" and data[8:12]==b"WEBP":
        declared=int.from_bytes(data[4:8],"little")+8
        pos=12;count=0
        while pos+8<=n and count<4096:
            size=int.from_bytes(data[pos+4:pos+8],"little")
            end=pos+8+size+(size%2)
            if end>n:
                break
            count+=1
            pos=end
        return {"format":"WEBP","declared_size_matches":declared==n,
                "chunks_checked":count,"unparsed_bytes":n-pos}
    return {"format":"Unknown","note":"No supported structural header; no decoding attempted."}
