"""Permanent pixel masking and visible purpose watermark for a local image copy.

Only PNG/JPEG raster images; original remains untouched. Not a PDF redactor,
OCR detector or proof of recipient identity. Install Pillow separately.
"""
from pathlib import Path
import tempfile
from guardian_documents import publish_copy
MAX_PIXELS=20_000_000
MAX_SOURCE=64*1024*1024

def create_copy(source,destination,rectangles,purpose):
    from PIL import Image,ImageDraw,ImageOps
    src,dst=Path(source),Path(destination)
    if src.is_symlink() or not src.is_file() or src.stat().st_size>MAX_SOURCE or dst.suffix.lower()!=".png":
        raise ValueError("Select a regular PNG/JPEG up to 64 MiB and an absent PNG output")
    if dst.exists() or dst.is_symlink() or not dst.parent.is_dir(): raise ValueError("Output must be absent")
    if not isinstance(purpose,str) or not 1<=len(purpose)<=80 or not all(32<=ord(c)<127 for c in purpose):
        raise ValueError("Enter a short printable ASCII purpose label without personal identifiers")
    if not isinstance(rectangles,(list,tuple)) or not 1<=len(rectangles)<=100:
        raise ValueError("Select at least one sensitive area to permanently mask")
    with Image.open(src) as original:
        if original.format not in ("PNG","JPEG") or original.width*original.height>MAX_PIXELS or getattr(original,"n_frames",1)!=1:
            raise ValueError("Only single-frame PNG/JPEG within pixel limit")
        oriented=ImageOps.exif_transpose(original).convert("RGB")
        # A fresh RGB canvas prevents metadata, alpha, and source thumbnails from leaking.
        out=Image.new("RGB",oriented.size)
        out.paste(oriented)
    w,h=out.size
    draw=ImageDraw.Draw(out)
    for rect in rectangles:
        if not isinstance(rect,(list,tuple)) or len(rect)!=4 or any(type(v) is not int for v in rect):
            raise ValueError("Mask coordinates must be four integers")
        x1,y1,x2,y2=rect
        if not (0<=x1<x2<=w and 0<=y1<y2<=h): raise ValueError("Mask outside displayed image")
        draw.rectangle((x1,y1,x2-1,y2-1),fill=(0,0,0))
    # Add a visible footer outside the original pixel area, never overwrite a mask.
    footer=Image.new("RGB",(w,h+32),(255,255,255))
    footer.paste(out,(0,0))
    d=ImageDraw.Draw(footer)
    label="PURPOSE: "+purpose
    if d.textbbox((0,0),label)[2]>w-12: raise ValueError("Purpose label too wide for this image")
    d.text((6,h+8),label,fill=(0,0,0))
    with tempfile.TemporaryDirectory(prefix=".guardian-mask-",dir=dst.parent) as tmp:
        stage=Path(tmp)/"masked.png"
        footer.save(stage,format="PNG")
        publish_copy(stage,dst)
    return {"masked_regions":len(rectangles),"output_size":(w,h+32),"limitation":"Inspect the entire copy before sharing; unselected sensitive information may remain."}
