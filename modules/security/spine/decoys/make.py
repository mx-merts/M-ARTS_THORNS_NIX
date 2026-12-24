#!/usr/bin/env python3
"""Makes the decoy files of SPINE (decoy.rs): make.py <output folder>

Real documents and pictures that open normally: some ransomware looks at type,
size and content before it bothers. The text is invented and the pictures are
computed, so there is nothing private in them. The same libraries always give the
same files; decoys from before an update are still recognised (decoy.rs).
"""
import math
import random
import sys
import zipfile
from pathlib import Path

from PIL import Image, ImageFilter

WORDS = """agreement party service period notice payment invoice amount annual
monthly account insurance coverage premium holder contract employer employee
address number date section terms conditions according provided written days
following between including liability claim damage signed copy office""".split()
XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
OPEN = "http://schemas.openxmlformats.org/"


def sentence(rnd):
    words = rnd.choices(WORDS, k=rnd.randint(8, 18))
    return " ".join(words).capitalize() + "."


def paragraphs(rnd, count):
    return [" ".join(sentence(rnd) for _ in range(rnd.randint(3, 6))) for _ in range(count)]


def office(path, main, kind, parts):
    """docx and xlsx are zip archives of XML files."""
    types = "".join(
        f'<Override PartName="/{name}" ContentType="application/vnd.openxmlformats-officedocument.{t}+xml"/>'
        for name, (t, _) in parts.items()
        if t
    )
    files = {
        "[Content_Types].xml": f'<Types xmlns="{OPEN}package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        f'<Default Extension="xml" ContentType="application/xml"/>{types}</Types>',
        "_rels/.rels": f'<Relationships xmlns="{OPEN}package/2006/relationships">'
        f'<Relationship Id="rId1" Type="{OPEN}officeDocument/2006/relationships/{kind}" Target="{main}"/>'
        "</Relationships>",
        **{name: body for name, (_, body) in parts.items()},
    }
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, body in files.items():
            info = zipfile.ZipInfo(name, (2025, 3, 11, 19, 42, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, XML + body)


def docx(path, rnd):
    text = "".join(
        f'<w:p><w:r><w:t xml:space="preserve">{p}</w:t></w:r></w:p>' for p in ["Employment contract"] + paragraphs(rnd, 60)
    )
    body = f'<w:document xmlns:w="{OPEN}wordprocessingml/2006/main"><w:body>{text}</w:body></w:document>'
    office(path, "word/document.xml", "officeDocument", {"word/document.xml": ("wordprocessingml.document.main", body)})


def xlsx(path, rnd):
    def cell(v):
        if isinstance(v, str):
            return f'<c t="inlineStr"><is><t>{v}</t></is></c>'
        return f"<c><v>{v}</v></c>"

    rows = [["Date", "Description", "Amount", "Balance"]]
    balance = 4200.0
    for i in range(900):
        amount = round(rnd.uniform(-480, 420), 2)
        balance = round(balance + amount, 2)
        rows.append([f"2025-{i // 75 + 1:02d}-{i % 28 + 1:02d}", " ".join(rnd.choices(WORDS, k=3)), amount, balance])
    data = "".join(f"<row>{''.join(cell(v) for v in r)}</row>" for r in rows)
    main = f'xmlns="{OPEN}spreadsheetml/2006/main"'
    rel = f'{OPEN}officeDocument/2006/relationships'
    office(path, "xl/workbook.xml", "officeDocument", {
        "xl/workbook.xml": (
            "spreadsheetml.sheet.main",
            f'<workbook {main} xmlns:r="{rel}"><sheets><sheet name="2025" sheetId="1" r:id="rId1"/></sheets></workbook>',
        ),
        "xl/worksheets/sheet1.xml": (
            "spreadsheetml.worksheet",
            f"<worksheet {main}><sheetData>{data}</sheetData></worksheet>",
        ),
        "xl/_rels/workbook.xml.rels": (
            "",
            f'<Relationships xmlns="{OPEN}package/2006/relationships">'
            f'<Relationship Id="rId1" Type="{rel}/worksheet" Target="worksheets/sheet1.xml"/></Relationships>',
        ),
    })


def pdf(path, rnd):
    pages = 9
    objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        f"<< /Type /Pages /Count {pages} /Kids [{' '.join(f'{4 + 2 * i} 0 R' for i in range(pages))}] >>",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    for i in range(pages):
        lines = []
        for p in paragraphs(rnd, 7):
            words = p.split()
            lines += [" ".join(words[k:k + 11]) for k in range(0, len(words), 11)] + [""]
        text = f"BT /F1 11 Tf 60 780 Td 14 TL (Insurance policy, page {i + 1}) Tj T* T* "
        text += " ".join(f"({line}) Tj T*" for line in lines[:50]) + " ET"
        objects.append(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {5 + 2 * i} 0 R >>"
        )
        objects.append(f"<< /Length {len(text)} >>\nstream\n{text}\nendstream")
    out, places = "%PDF-1.4\n", []
    for n, body in enumerate(objects, 1):
        places.append(len(out))
        out += f"{n} 0 obj\n{body}\nendobj\n"
    start = len(out)
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n" + "".join(f"{p:010d} 00000 n \n" for p in places)
    out += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n"
    path.write_bytes(out.encode("ascii"))


def picture(path, rnd, size, sky, ground):
    """A blurry landscape: a sky, three ranges of hills, a little grain."""
    width, height = size
    image = Image.new("RGB", size)
    waves = [[(rnd.uniform(1, 7), rnd.uniform(0, 6.3), rnd.uniform(0.01, 0.05)) for _ in range(5)] for _ in range(3)]
    pixels = image.load()
    for x in range(width):
        hills = [
            height * (0.45 + 0.17 * n + sum(a * math.sin(f * x / width * 6.3 + p) for f, p, a in w))
            for n, w in enumerate(waves)
        ]
        for y in range(height):
            layer = sum(y > h for h in hills)
            shade = 1 - 0.45 * y / height if layer == 0 else 1 - 0.24 * layer
            grain = rnd.randint(-9, 9)
            pixels[x, y] = tuple(max(0, min(255, int(c * shade) + grain)) for c in (ground if layer else sky))
    image.filter(ImageFilter.GaussianBlur(1)).save(path, quality=88)


def main(out):
    documents, pictures = out / "documents", out / "pictures"
    documents.mkdir(parents=True)
    pictures.mkdir()
    # Names from both ends of the alphabet: whoever goes through the folder in
    # order meets one early.
    xlsx(documents / "Accounts 2025.xlsx", random.Random(1))
    pdf(documents / "Insurance policy.pdf", random.Random(2))
    docx(documents / "Work contract.docx", random.Random(3))
    picture(pictures / "Anniversary.jpg", random.Random(4), (1280, 853), (232, 178, 140), (96, 88, 74))
    picture(pictures / "Winter trip.png", random.Random(5), (960, 640), (170, 198, 226), (206, 214, 222))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
