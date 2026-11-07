"""Génère toute l'identité visuelle d'UNTECH Total Security à partir du logo.

Usage : python tools/apply_logo.py assets/untech-logo-original.jpg

Produit :
  assets/untech.ico                 icône de l'exécutable et de l'installateur (16 à 256 px)
  assets/untech-icon.png            emblème détouré 256 px
  assets/untech-logo.png            logo complet détouré
  installer/wizard.bmp, wizard-small.bmp   images de l'installateur
  untech/branding.py                palette de couleurs + images intégrées (Base64)
"""
from __future__ import annotations

import base64
import colorsys
import io
import sys
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent


def remove_white(im: Image.Image) -> Image.Image:
    """Fond blanc → transparent, sans liseré blanc (décomposition alpha sur fond blanc)."""
    im = im.convert("RGB")
    out = Image.new("RGBA", im.size)
    src, dst = im.load(), out.load()
    for y in range(im.size[1]):
        for x in range(im.size[0]):
            r, g, b = src[x, y]
            a = min(255, max(0, (255 - min(r, g, b)) * 3 - 15))
            if a == 0:
                dst[x, y] = (0, 0, 0, 0)
                continue
            f = a / 255.0
            rr, gg, bb = (int(min(255, max(0, (c - (1 - f) * 255) / f))) for c in (r, g, b))
            dst[x, y] = (rr, gg, bb, a)
    return out


def bands(im: Image.Image, threshold: int = 200) -> list[tuple[int, int]]:
    gray = im.convert("L")
    w, h = gray.size
    px = gray.load()
    rows = [any(px[x, y] < threshold for x in range(0, w, 2)) for y in range(h)]
    out, start = [], None
    for y, on in enumerate(rows + [False]):
        if on and start is None:
            start = y
        elif not on and start is not None:
            if y - start > 5:
                out.append((start, y))
            start = None
    return out


def tight_bbox(img: Image.Image):
    """Boîte englobante des pixels vraiment visibles (ignore le grain JPEG des bords)."""
    return img.getchannel("A").point(lambda a: 255 if a > 90 else 0).getbbox()


def square(img: Image.Image, pad: float = 0.06) -> Image.Image:
    bbox = tight_bbox(img)
    img = img.crop(bbox)
    side = int(max(img.size) * (1 + 2 * pad))
    canvas = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    canvas.paste(img, ((side - img.width) // 2, (side - img.height) // 2), img)
    return canvas


def compact(src: Image.Image, band: tuple[int, int]) -> Image.Image:
    """Emblème sans les circuits (à droite, sous l'anneau) : plus lisible en petite taille."""
    crop = src.crop((0, band[0] - 4, src.width, band[1] + 4)).copy()
    gray = crop.convert("L")
    left, top, right, bottom = gray.point(lambda v: 255 if v < 200 else 0).getbbox()
    cut_x = left + int(0.72 * (right - left))
    cut_y = top + int(0.36 * (bottom - top))
    ImageDraw.Draw(crop).rectangle([cut_x, cut_y, crop.width, crop.height], fill="white")
    return square(remove_white(crop), pad=0.04)


def tile(emblem: Image.Image, size: int = 256) -> Image.Image:
    """Icône d'application : emblème sur une tuile blanche arrondie (lisible sur fond clair ou sombre)."""
    canvas = Image.new("RGBA", (size * 4, size * 4), (0, 0, 0, 0))
    d = ImageDraw.Draw(canvas)
    d.rounded_rectangle([8, 8, size * 4 - 8, size * 4 - 8], radius=int(size * 4 * 0.22), fill="white",
                        outline=(214, 226, 242, 255), width=10)
    inner = emblem.crop(tight_bbox(emblem))
    scale = min(size * 4 * 0.86 / inner.width, size * 4 * 0.80 / inner.height)
    inner = inner.resize((int(inner.width * scale), int(inner.height * scale)), Image.LANCZOS)
    canvas.paste(inner, ((canvas.width - inner.width) // 2, (canvas.height - inner.height) // 2), inner)
    return canvas.resize((size, size), Image.LANCZOS)


def for_dark(img: Image.Image) -> Image.Image:
    """Variante pour fond sombre : les parties bleu nuit deviennent progressivement blanches."""
    out = img.copy()
    px = out.load()
    for y in range(out.height):
        for x in range(out.width):
            r, g, b, a = px[x, y]
            if not a:
                continue
            lum = 0.3 * r + 0.59 * g + 0.11 * b
            if lum < 95:
                t = min(1.0, (95 - lum) / 95 * 1.8)
                px[x, y] = (int(r + (255 - r) * t), int(g + (255 - g) * t), int(b + (255 - b) * t), a)
    return out


def b64png(img: Image.Image) -> str:
    buf = io.BytesIO()
    img.save(buf, "PNG", optimize=True)
    return base64.b64encode(buf.getvalue()).decode("ascii")


def hexc(rgb) -> str:
    return "#%02x%02x%02x" % tuple(int(c) for c in rgb[:3])


def shade(rgb, light: float = None, sat: float = None):
    h, l, s = colorsys.rgb_to_hls(*(c / 255 for c in rgb[:3]))
    l = l if light is None else light
    s = s if sat is None else sat
    return tuple(round(c * 255) for c in colorsys.hls_to_rgb(h, l, s))


def brand_colors(emblem: Image.Image) -> dict:
    """Cyan (le plus clair et saturé), bleu (moyen) et bleu nuit (le plus sombre) du logo."""
    px = [p for p in emblem.resize((160, 160)).getdata() if p[3] > 240]
    def hls(p):
        return colorsys.rgb_to_hls(*(c / 255 for c in p[:3]))
    blues = [p for p in px if hls(p)[2] > 0.5]
    cyan = max(blues, key=lambda p: (hls(p)[1] * hls(p)[2], -hls(p)[0]))
    navy = min(px, key=lambda p: sum(p[:3]))
    mid = sorted(blues, key=lambda p: hls(p)[1])[len(blues) // 2]
    return {"cyan": cyan, "blue": mid, "navy": navy}


def palette(colors: dict) -> dict:
    blue, cyan, navy = colors["blue"], colors["cyan"], colors["navy"]
    return {
        "bg": "#f3f6fb", "card": "#ffffff", "text": hexc(shade(navy, light=0.13)),
        "muted": "#5b6b82", "border": "#dce3ee",
        "accent": hexc(shade(blue, light=0.50, sat=0.82)),
        "accent_dark": hexc(shade(blue, light=0.38, sat=0.85)),
        "accent_light": hexc(shade(blue, light=0.95, sat=0.85)),
        "accent_soft": hexc(shade(blue, light=0.88, sat=0.80)),
        "cyan": hexc(shade(cyan, light=0.52, sat=0.95)),
        "navy": hexc(shade(navy, light=0.13)),
        "side": hexc(shade(navy, light=0.13)), "side_fg": "#b8c6dd",
        "side_hover": hexc(shade(navy, light=0.20)),
        "side_active": hexc(shade(blue, light=0.50, sat=0.82)),
        "ok": "#16a34a", "warn": "#d97706", "bad": "#dc2626",
        "info": hexc(shade(blue, light=0.50, sat=0.82)),
    }


def wizard_images(logo: Image.Image, emblem: Image.Image, pal: dict) -> None:
    big = Image.new("RGB", (164, 314), "white")
    lg = logo.copy()
    lg.thumbnail((140, 140), Image.LANCZOS)
    big.paste(lg, ((164 - lg.width) // 2, 70), lg)
    d = ImageDraw.Draw(big)
    d.rectangle([0, 300, 164, 314], fill=pal["accent"])
    big.save(ROOT / "installer" / "wizard.bmp")
    small = Image.new("RGB", (55, 55), "white")
    em = emblem.resize((51, 51), Image.LANCZOS)
    small.paste(em, (2, 2), em)
    small.save(ROOT / "installer" / "wizard-small.bmp")


def tray_variant(emblem: Image.Image, dot: str | None) -> Image.Image:
    img = emblem.resize((64, 64), Image.LANCZOS)
    if dot:
        d = ImageDraw.Draw(img)
        d.ellipse([40, 40, 63, 63], fill=dot, outline="white", width=3)
    return img


def main(path: str) -> None:
    src = Image.open(path).convert("RGB")
    b = bands(src)
    if len(b) < 2:
        raise SystemExit("Logo non reconnu : emblème et texte introuvables.")
    w = src.width
    emblem = remove_white(src.crop((0, b[0][0] - 4, w, b[0][1] + 4)))
    emblem = square(emblem)
    wordmark = remove_white(src.crop((0, b[1][0] - 4, w, b[1][1] + 4)))
    wordmark = wordmark.crop(tight_bbox(wordmark))
    tagline = remove_white(src.crop((0, b[2][0] - 4, w, b[2][1] + 4))) if len(b) > 2 else None
    full = remove_white(src.crop((0, b[0][0] - 10, w, b[-1][1] + 10)))
    full = full.crop(tight_bbox(full))

    assets = ROOT / "assets"
    icon = compact(src, b[0])
    big = tile(icon)
    big.save(assets / "untech-icon.png")
    sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    big.save(assets / "untech.ico", sizes=[(s, s) for s in sizes])
    full.save(assets / "untech-logo.png")

    colors = brand_colors(emblem)
    pal = palette(colors)
    wizard_images(full, icon, pal)

    # mot « UNTECH » adapté au fond bleu nuit : les lettres sombres passent en blanc
    wm = wordmark.copy()
    wp = wm.load()
    for y in range(wm.height):
        for x in range(wm.width):
            r, g, bb, a = wp[x, y]
            if a and (r + g + bb) < 200:
                wp[x, y] = (255, 255, 255, a)
    wm_side = wm.copy()
    wm_side.thumbnail((124, 32), Image.LANCZOS)

    images = {
        "ICON_64": b64png(big.resize((64, 64), Image.LANCZOS)),
        "EMBLEM_DARK_56": b64png(for_dark(emblem.resize((56, 56), Image.LANCZOS))),
        "EMBLEM_120": b64png(emblem.resize((120, 120), Image.LANCZOS)),
        "WORDMARK_LIGHT": b64png(wm_side),
        "LOGO_240": b64png(full.resize((240, int(240 * full.height / full.width)), Image.LANCZOS)),
        "TRAY_OK": b64png(tray_variant(big, None)),
        "TRAY_WARN": b64png(tray_variant(big, pal["warn"])),
        "TRAY_BAD": b64png(tray_variant(big, pal["bad"])),
    }
    lines = ['"""Identité visuelle d\'UNTECH Total Security (généré par tools/apply_logo.py)."""', "",
             "PALETTE = {"]
    lines += [f'    "{k}": "{v}",' for k, v in pal.items()]
    lines += ["}", "", "BRAND_COLORS = {" + ", ".join(f'"{k}": "{hexc(v)}"' for k, v in colors.items()) + "}", ""]
    for name, data in images.items():
        chunks = [data[i:i + 100] for i in range(0, len(data), 100)]
        lines.append(f"{name} = (")
        lines += [f'    "{c}"' for c in chunks]
        lines.append(")")
    (ROOT / "untech" / "branding.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("Couleurs du logo :", {k: hexc(v) for k, v in colors.items()})
    print("Palette :", pal)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else str(ROOT / "assets" / "untech-logo-original.jpg"))
