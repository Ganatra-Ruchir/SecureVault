import struct
import unittest
import zlib
from format_analysis import inspect_structure


class FormatTests(unittest.TestCase):
    def test_png_crc_and_truncation(self):
        def chunk(tag,body):
            return struct.pack(">I",len(body))+tag+body+struct.pack(">I",zlib.crc32(tag+body)&0xffffffff)
        png=b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",8,12,8,2,0,0,0))+chunk(b"IEND",b"")
        r=inspect_structure(png)
        self.assertEqual(r["header"]["width"],8)
        self.assertEqual(r["crc_mismatches"],0)
        self.assertTrue(r["end_marker_seen"])
        self.assertFalse(inspect_structure(png[:-2])["end_marker_seen"])
        b=bytearray(png);b[20]^=1
        self.assertEqual(inspect_structure(b)["crc_mismatches"],1)

    def test_sqlite_and_wave_headers(self):
        b=bytearray(100);b[:16]=b"SQLite format 3\x00";b[16:18]=b"\x10\x00"
        self.assertEqual(inspect_structure(b)["page_size"],4096)
        fmt=struct.pack("<HHIIHH",1,2,44100,176400,4,16)
        wave=b"RIFF"+struct.pack("<I",28)+b"WAVEfmt "+struct.pack("<I",16)+fmt
        self.assertTrue(inspect_structure(wave)["size_matches"])
        self.assertEqual(inspect_structure(wave)["audio_header"]["channels"],2)

    def test_other_formats_no_payload(self):
        self.assertEqual(inspect_structure(b"%PDF-1.7\nsecret")["version"],"1.7")
        self.assertNotIn("secret",str(inspect_structure(b"%PDF-1.7\nsecret")))
        self.assertFalse(inspect_structure(b"PK\x03\x04fake")["end_record_candidate"])
        self.assertEqual(inspect_structure(b"\x1f\x8b")["header_complete"],False)
        self.assertEqual(inspect_structure(b"GIF89a")["width"],None)

    def test_truncated_headers_and_bounded_mutations(self):
        import random
        rng=random.Random(42)
        headers=(b"\x89PNG\r\n\x1a\n",b"SQLite format 3\x00",b"RIFF\x00\x00\x00\x00WAVE",b"GIF89a",b"PK\x03\x04",b"%PDF-",b"\x1f\x8b")
        for header in headers:
            for size in (0,1,8,12,31,100,512):
                payload=header+bytes(rng.randrange(256) for _ in range(size))
                result=inspect_structure(payload)
                self.assertIn("format",result)

    def test_bmp_tiff_webp_bounds(self):
        import struct
        bmp=b"BM"+struct.pack("<IHHII",26,0,0,26,12)+b"\x00"*8
        self.assertTrue(inspect_structure(bmp)["dib_fits"])
        self.assertFalse(inspect_structure(b"BM")["header_complete"])
        self.assertTrue(inspect_structure(b"II*\x00\x08\x00\x00\x00\x00\x00")["first_directory_in_bounds"])
        self.assertFalse(inspect_structure(b"MM\x00*\xff\xff\xff\xff")["first_directory_in_bounds"])
        webp=b"RIFF"+struct.pack("<I",14)+b"WEBP"+b"VP8 "+struct.pack("<I",2)+b"xx"
        self.assertTrue(inspect_structure(webp)["declared_size_matches"])
        self.assertEqual(inspect_structure(webp)["chunks_checked"],1)
        self.assertEqual(inspect_structure(webp[:-1])["chunks_checked"],0)
