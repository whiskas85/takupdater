"""
Iconset «Softair» per ATAK / WinTAK / iTAK / TAKX.

Genera Softair-iconset.zip (iconset.xml + PNG 32x32 in cartelle = gruppi della palette)
e preview.png (anteprima ingrandita su sfondo chiaro e scuro).

Convenzione colori:
  • da fare  → colore del tipo (obiettivi rossi, waypoint blu, recon arancio, spot giallo)
  • fatto    → grigio con spunta ✓
Per segnare un punto come fatto, in ATAK si cambia l'icona del marker con la versione «fatto».

Uso:  python iconset/make_iconset.py
"""
import io
import os
import zipfile
from PIL import Image, ImageDraw, ImageFont

S = 256                       # disegno in alta risoluzione, poi riduzione a 32 px
OUT_PX = 32                   # ATAK ridimensiona comunque ogni icona a 32x32
UID = "5f0c8e9a-3b7d-4c2e-9a61-7d2b5e4f1a08"   # fisso: i marker condivisi puntano a UID/gruppo/file
NAME = "Softair"
HERE = os.path.dirname(os.path.abspath(__file__))
FONT = "C:/Windows/Fonts/arialbd.ttf" if os.name == "nt" else "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"

INK = (17, 17, 17, 255)       # contorno scuro (leggibile su mappe chiare e satellite)
WHITE = (255, 255, 255, 255)
GREY = (125, 133, 144, 255)   # «fatto»
OW = 14                       # spessore contorno a 256 px

COL = {
    "obj": (214, 40, 40, 255),     # rosso
    "wp": (31, 111, 235, 255),     # blu
    "recon": (240, 136, 20, 255),  # arancio
    "spot": (245, 200, 20, 255),   # giallo
    "ing": (46, 160, 67, 255),     # verde
    "exf": (230, 92, 0, 255),      # arancio scuro
    "ie": (20, 150, 160, 255),     # verde acqua
    "park": (31, 111, 235, 255),   # blu
}


def canvas():
    return Image.new("RGBA", (S, S), (0, 0, 0, 0))


def font(px):
    return ImageFont.truetype(FONT, px)


def text_center(d, txt, px, fill, cy=S / 2):
    f = font(px)
    b = d.textbbox((0, 0), txt, font=f, stroke_width=0)
    w, h = b[2] - b[0], b[3] - b[1]
    d.text(((S - w) / 2 - b[0], cy - h / 2 - b[1]), txt, font=f, fill=fill)


# ── forme ───────────────────────────────────────────────────────────────────
def obiettivo(c):
    im = canvas(); d = ImageDraw.Draw(im)
    m = 14
    d.ellipse([m, m, S - m, S - m], fill=c, outline=INK, width=OW)
    r1 = 78; d.ellipse([S/2 - r1, S/2 - r1, S/2 + r1, S/2 + r1], fill=WHITE)
    r2 = 52; d.ellipse([S/2 - r2, S/2 - r2, S/2 + r2, S/2 + r2], fill=c)
    r3 = 24; d.ellipse([S/2 - r3, S/2 - r3, S/2 + r3, S/2 + r3], fill=WHITE)
    return im


def tag(c, txt, px):
    im = canvas(); d = ImageDraw.Draw(im)
    m = 12
    d.rounded_rectangle([m, 40, S - m, S - 40], radius=40, fill=c, outline=INK, width=OW)
    text_center(d, txt, px, WHITE)
    return im


def waypoint(c):
    im = canvas(); d = ImageDraw.Draw(im)
    m = 12; h = S / 2
    d.polygon([(h, m), (S - m, h), (h, S - m), (m, h)], fill=c, outline=INK)
    d.line([(h, m), (S - m, h), (h, S - m), (m, h), (h, m)], fill=INK, width=OW, joint="curve")
    r = 30; d.ellipse([h - r, h - r, h + r, h + r], fill=WHITE)
    return im


def recon(c):
    im = canvas(); d = ImageDraw.Draw(im)
    m = 14
    d.ellipse([m, m, S - m, S - m], fill=c, outline=INK, width=OW)
    # occhio: mandorla bianca con iride scura
    pts = []
    import math
    for i in range(0, 181, 6):
        a = math.radians(i)
        pts.append((S/2 - 92 * math.cos(a), S/2 - 52 * math.sin(a)))
    for i in range(0, 181, 6):
        a = math.radians(i)
        pts.append((S/2 + 92 * math.cos(a), S/2 + 52 * math.sin(a)))
    d.polygon(pts, fill=WHITE)
    r = 34; d.ellipse([S/2 - r, S/2 - r, S/2 + r, S/2 + r], fill=INK)
    r = 12; d.ellipse([S/2 - r + 12, S/2 - r - 12, S/2 + r + 12, S/2 + r - 12], fill=WHITE)
    return im


def spotmap(c):
    im = canvas(); d = ImageDraw.Draw(im)
    m = 40
    d.ellipse([m, m, S - m, S - m], fill=c, outline=INK, width=OW)
    r = 26; d.ellipse([S/2 - r, S/2 - r, S/2 + r, S/2 + r], fill=INK)
    # tacche di mira esterne
    for (x1, y1, x2, y2) in [(S/2, 4, S/2, m + 6), (S/2, S - m - 6, S/2, S - 4),
                             (4, S/2, m + 6, S/2), (S - m - 6, S/2, S - 4, S/2)]:
        d.line([(x1, y1), (x2, y2)], fill=INK, width=OW + 4)
    return im


def arrow_badge(c, kind):
    """Cerchio con freccia: 'in' (giù, si entra), 'out' (su, si esce), 'both' (⇅)."""
    im = canvas(); d = ImageDraw.Draw(im)
    m = 14
    d.ellipse([m, m, S - m, S - m], fill=c, outline=INK, width=OW)

    def arr(x, top, bottom, down, w=34, head=50):
        if down:
            d.rectangle([x - w/2, top, x + w/2, bottom - head], fill=WHITE)
            d.polygon([(x - head, bottom - head), (x + head, bottom - head), (x, bottom)], fill=WHITE)
        else:
            d.rectangle([x - w/2, top + head, x + w/2, bottom], fill=WHITE)
            d.polygon([(x - head, top + head), (x + head, top + head), (x, top)], fill=WHITE)

    if kind == "in":
        arr(S/2, 58, 182, True, 40, 58); d.rectangle([62, 190, S - 62, 208], fill=WHITE)
    elif kind == "out":
        d.rectangle([62, 48, S - 62, 66], fill=WHITE); arr(S/2, 74, 198, False, 40, 58)
    else:
        arr(S/2 - 42, 52, 204, True, 30, 44); arr(S/2 + 42, 52, 204, False, 30, 44)
    return im


def parcheggio(c):
    im = canvas(); d = ImageDraw.Draw(im)
    m = 16
    d.rounded_rectangle([m, m, S - m, S - m], radius=44, fill=c, outline=INK, width=OW)
    text_center(d, "P", 190, WHITE, cy=S / 2 + 4)
    return im


def done_badge(im):
    """Versione «fatto»: icona grigia rimpicciolita in alto a sinistra + spunta in basso a destra
    (così la spunta non copre scritte come IN/OUT)."""
    k = 0.80
    small = im.resize((int(S * k), int(S * k)), Image.LANCZOS)
    im = canvas(); im.alpha_composite(small, (0, 0))
    d = ImageDraw.Draw(im)
    r = 58; cx, cy = S - r - 2, S - r - 2
    d.ellipse([cx - r, cy - r, cx + r, cy + r], fill=INK, outline=WHITE, width=10)
    d.line([(cx - 30, cy + 2), (cx - 8, cy + 26), (cx + 32, cy - 24)], fill=WHITE, width=20, joint="curve")
    return im


# ── catalogo: (gruppo, file, funzione(colore), colore, con stati) ─────────────
ITEMS = [
    ("Obiettivi",   "obiettivo",      obiettivo,                       COL["obj"],   True),
    ("Obiettivi",   "in_obj",         lambda c: tag(c, "IN", 120),     COL["obj"],   True),
    ("Obiettivi",   "out_obj",        lambda c: tag(c, "OUT", 92),     COL["obj"],   True),
    ("Navigazione", "waypoint",       waypoint,                        COL["wp"],    True),
    ("Navigazione", "recon",          recon,                           COL["recon"], True),
    ("Navigazione", "spotmap",        spotmap,                         COL["spot"],  True),
    ("Logistica",   "ingresso",       lambda c: arrow_badge(c, "in"),  COL["ing"],   False),
    ("Logistica",   "esfiltrazione",  lambda c: arrow_badge(c, "out"), COL["exf"],   False),
    ("Logistica",   "ingresso_esfiltrazione", lambda c: arrow_badge(c, "both"), COL["ie"], False),
    ("Logistica",   "parcheggio",     parcheggio,                      COL["park"],  False),
]


def build():
    icons = []   # (gruppo, nome file, Image 32px, Image grande per anteprima)
    for group, base, fn, color, states in ITEMS:
        variants = [(base + "_da_fare.png", fn(color)), (base + "_fatto.png", done_badge(fn(GREY)))] if states \
            else [(base + ".png", fn(color))]
        for name, big in variants:
            icons.append((group, name, big.resize((OUT_PX, OUT_PX), Image.LANCZOS), big))

    xml = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
           f'<iconset version="1" name="{NAME}" uid="{UID}" defaultGroup="Obiettivi" skipResize="false">']
    xml += [f'  <icon name="{n}"/>' for _, n, _, _ in icons]
    xml.append('</iconset>')

    zpath = os.path.join(HERE, "Softair-iconset.zip")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("iconset.xml", "\n".join(xml) + "\n")
        for group, name, small, _ in icons:
            b = io.BytesIO(); small.save(b, "PNG")
            z.writestr(f"{group}/{name}", b.getvalue())

    # anteprima: riga per icona, 32 px reali + ingrandimento, su sfondo chiaro e scuro
    cell, pad = 96, 10
    cols = 4
    rows = (len(icons) + cols - 1) // cols
    W, H = cols * (cell * 2 + 220), rows * (cell + 28) + 20
    prev = Image.new("RGBA", (W, H), (255, 255, 255, 255))
    d = ImageDraw.Draw(prev); f = font(15)
    for i, (group, name, small, big) in enumerate(icons):
        x0 = (i % cols) * (cell * 2 + 220); y0 = (i // cols) * (cell + 28) + 10
        d.rectangle([x0 + pad, y0, x0 + pad + cell, y0 + cell], fill=(222, 226, 230, 255))
        d.rectangle([x0 + pad + cell, y0, x0 + pad + 2 * cell, y0 + cell], fill=(40, 48, 58, 255))
        up = small.resize((64, 64), Image.NEAREST)
        prev.alpha_composite(up, (int(x0 + pad + (cell - 64) / 2), int(y0 + (cell - 64) / 2)))
        prev.alpha_composite(up, (int(x0 + pad + cell + (cell - 64) / 2), int(y0 + (cell - 64) / 2)))
        d.text((x0 + pad + 2 * cell + 10, y0 + cell / 2 - 18), group, font=font(13), fill=(110, 118, 128, 255))
        d.text((x0 + pad + 2 * cell + 10, y0 + cell / 2), name.replace(".png", ""), font=f, fill=(20, 20, 20, 255))
    prev.save(os.path.join(HERE, "preview.png"))
    print(f"ok: {len(icons)} icone -> {zpath}")


if __name__ == "__main__":
    build()
