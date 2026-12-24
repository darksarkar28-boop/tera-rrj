"""Independent synthetic born-digital PDF layouts and hand-authored expected reading order."""
from io import BytesIO
import random

from reportlab.pdfgen import canvas
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont


def make(lines,rtl=False,rotation=0):
    data=BytesIO()
    c=canvas.Canvas(data,pagesize=(600,800),invariant=1)
    if rotation:c.setPageRotation(rotation)
    if rtl:
        pdfmetrics.registerFont(TTFont("FixtureHebrew","/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"))
    shuffled=list(lines)
    random.Random(20261223).shuffle(shuffled) # PDF content stream intentionally not reading order
    for x,y,text,size in shuffled:
        c.setFont("FixtureHebrew" if rtl else "Helvetica",size)
        if rtl:
            # Visible right-to-left glyph sequence plus logical Unicode /ActualText.
            c.addLiteral("/Span << /ActualText <FEFF"+text.encode("utf-16-be").hex().upper()+"> >> BDC")
            c.drawRightString(x,y,text[::-1])
            c.addLiteral("EMC")
        else:c.drawString(x,y,text)
    c.showPage();c.save()
    return data.getvalue()


def spanning():
    lines=[(30,750,"WIDE MAIN HEADLINE ACROSS BOTH COLUMNS",20),
           (30,700,"Left one alpha",12),(330,700,"Right one alpha",12),
           (30,680,"Left two alpha",12),(330,680,"Right two alpha",12),
           (30,660,"Left three alpha",12),(330,660,"Right three alpha",12),
           (30,600,"SECOND WIDE HEADLINE ACROSS BOTH COLUMNS",19),
           (30,550,"Left one beta",12),(330,550,"Right one beta",12),
           (30,530,"Left two beta",12),(330,530,"Right two beta",12)]
    expected=["WIDE MAIN HEADLINE ACROSS BOTH COLUMNS","Left one alpha","Left two alpha","Left three alpha",
              "Right one alpha","Right two alpha","Right three alpha","SECOND WIDE HEADLINE ACROSS BOTH COLUMNS",
              "Left one beta","Left two beta","Right one beta","Right two beta"]
    return make(lines),expected


def three_columns():
    lines=[(30,710,"First column A",12),(222,710,"Middle column A",12),(420,710,"Last column A",12),
           (30,685,"First column B",12),(222,685,"Middle column B",12),(420,685,"Last column B",12),
           (30,660,"First column C",12),(222,660,"Middle column C",12),(420,660,"Last column C",12)]
    expected=["First column A","First column B","First column C","Middle column A","Middle column B",
              "Middle column C","Last column A","Last column B","Last column C"]
    return make(lines),expected


def hebrew():
    lines=[(260,700,"אחד",16),(560,700,"ראשון",16),(260,675,"שנים",16),(560,675,"שני",16),
           (260,650,"שלוש",16),(560,650,"שלישי",16)]
    return make(lines,rtl=True),["ראשון","שני","שלישי","אחד","שנים","שלוש"]


def aside_caption():
    lines=[(30,700,"Left first",12),(330,700,"Right first",12),(30,682,"Caption: note",12),
           (30,650,"Left second",12),(170,650,"Sidebar: note",12),(330,650,"Right second",12),
           (30,620,"Left third",12),(330,620,"Right third",12)]
    expected=["Left first","Caption: note","Left second","Sidebar: note","Left third",
              "Right first","Right second","Right third"]
    return make(lines),expected


def nested():
    lines=[(30,750,"Beginning full width of the page with introduction paragraph",16),
           (30,698,"First segment left",12),(320,698,"First segment right",12),
           (30,674,"Second segment left",12),(320,674,"Second segment right",12),
           (30,620,"A concluding full width section that spans the previous columns",16),
           (30,590,"Another full width line for the conclusion of this document",16)]
    expected=["Beginning full width of the page with introduction paragraph","First segment left",
              "Second segment left","First segment right","Second segment right",
              "A concluding full width section that spans the previous columns",
              "Another full width line for the conclusion of this document"]
    return make(lines),expected
