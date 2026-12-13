#!/usr/bin/env python3
"""Djn Link app icon: phone + monitor joined by a gold link, navy/violet/gold.
Drawn at 4x supersample, exported as multi-size ICO + PNG previews."""
from PIL import Image, ImageDraw, ImageFilter
import math, os

S = 4            # supersample
W = 1024 * S
OUT = os.path.dirname(os.path.abspath(__file__))

def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))

# --- background: diagonal navy -> violet gradient in a rounded square ---
bg = Image.new("RGB", (W, W))
px = bg.load()
top, mid, bot = (7, 11, 30), (27, 17, 69), (59, 29, 143)
for y in range(W):
    for x in range(0, W, 4):
        t = (x + y) / (2 * W)
        c = lerp(top, mid, t * 2) if t < 0.5 else lerp(mid, bot, (t - 0.5) * 2)
        for dx in range(4):
            if x + dx < W:
                px[x + dx, y] = c

img = Image.new("RGBA", (W, W), (0, 0, 0, 0))
mask = Image.new("L", (W, W), 0)
ImageDraw.Draw(mask).rounded_rectangle([0, 0, W - 1, W - 1], radius=225 * S, fill=255)
img.paste(bg, (0, 0), mask)
d = ImageDraw.Draw(img, "RGBA")

# soft violet glow behind the mark
glow = Image.new("RGBA", (W, W), (0, 0, 0, 0))
ImageDraw.Draw(glow).ellipse([180 * S, 180 * S, 844 * S, 844 * S], fill=(124, 77, 255, 90))
img.alpha_composite(glow.filter(ImageFilter.GaussianBlur(90 * S)))
d = ImageDraw.Draw(img, "RGBA")

GOLD = (245, 197, 66, 255)
GOLD_D = (217, 164, 32, 255)
WHITE = (240, 244, 255, 255)
CYAN = (94, 234, 212, 255)

# gold rim
d.rounded_rectangle([14 * S, 14 * S, W - 14 * S, W - 14 * S], radius=212 * S,
                    outline=GOLD, width=16 * S)

# --- monitor (upper right) ---
mx0, my0, mx1, my1 = 420 * S, 235 * S, 845 * S, 545 * S
d.rounded_rectangle([mx0, my0, mx1, my1], radius=42 * S,
                    fill=(13, 18, 43, 255), outline=WHITE, width=34 * S)
# screen sheen
d.rounded_rectangle([mx0 + 34 * S, my0 + 34 * S, mx1 - 34 * S, my1 - 34 * S],
                    radius=26 * S, fill=(38, 28, 92, 255))
# stand
cx = (mx0 + mx1) // 2
d.line([cx, my1, cx, my1 + 62 * S], fill=WHITE, width=34 * S)
d.line([cx - 105 * S, my1 + 72 * S, cx + 105 * S, my1 + 72 * S], fill=WHITE, width=30 * S)
for ex in (cx - 105 * S, cx + 105 * S):
    d.ellipse([ex - 15 * S, my1 + 57 * S, ex + 15 * S, my1 + 87 * S], fill=WHITE)

# --- phone (lower left, overlapping) ---
phx0, phy0, phx1, phy1 = 195 * S, 420 * S, 470 * S, 820 * S
shadow = Image.new("RGBA", (W, W), (0, 0, 0, 0))
ImageDraw.Draw(shadow).rounded_rectangle(
    [phx0 + 10 * S, phy0 + 16 * S, phx1 + 10 * S, phy1 + 16 * S],
    radius=58 * S, fill=(0, 0, 0, 140))
img.alpha_composite(shadow.filter(ImageFilter.GaussianBlur(18 * S)))
d = ImageDraw.Draw(img, "RGBA")
d.rounded_rectangle([phx0, phy0, phx1, phy1], radius=58 * S,
                    fill=(24, 16, 64, 255), outline=GOLD, width=30 * S)
d.rounded_rectangle([phx0 + 30 * S, phy0 + 64 * S, phx1 - 30 * S, phy1 - 64 * S],
                    radius=34 * S, fill=(64, 38, 150, 255))
# speaker dot + home bar
pcx = (phx0 + phx1) // 2
d.ellipse([pcx - 13 * S, phy0 + 22 * S, pcx + 13 * S, phy0 + 48 * S], fill=GOLD)
d.rounded_rectangle([pcx - 52 * S, phy1 - 42 * S, pcx + 52 * S, phy1 - 24 * S],
                    radius=9 * S, fill=GOLD)

# --- gold link chain across the overlap (the "Link") ---
# two interlocking rounded links, diagonal
def link(cx_, cy_, angle_deg, color):
    layer = Image.new("RGBA", (W, W), (0, 0, 0, 0))
    ld = ImageDraw.Draw(layer)
    lw, lh, th = 300 * S, 168 * S, 46 * S
    ld.rounded_rectangle([cx_ - lw // 2, cy_ - lh // 2, cx_ + lw // 2, cy_ + lh // 2],
                         radius=lh // 2, outline=color, width=th)
    layer = layer.rotate(angle_deg, resample=Image.BICUBIC, center=(cx_, cy_))
    img.alpha_composite(layer)

link(455 * S, 560 * S, 38, GOLD)
link(600 * S, 455 * S, 38, CYAN)
d = ImageDraw.Draw(img, "RGBA")
# node sparkle where they cross
nx, ny = 528 * S, 508 * S
d.ellipse([nx - 26 * S, ny - 26 * S, nx + 26 * S, ny + 26 * S], fill=WHITE)
d.ellipse([nx - 13 * S, ny - 13 * S, nx + 13 * S, ny + 13 * S], fill=GOLD_D)

master = img.resize((1024, 1024), Image.LANCZOS)
master.save(os.path.join(OUT, "icon-1024.png"))
master.resize((256, 256), Image.LANCZOS).save(os.path.join(OUT, "icon-preview.png"))
# small-size legibility strip
strip = Image.new("RGBA", (256 + 128 + 64 + 48 + 32 + 16 + 50, 256), (40, 40, 48, 255))
x = 10
for sz in (256, 128, 64, 48, 32, 16):
    strip.alpha_composite(master.resize((sz, sz), Image.LANCZOS), (x, 256 - sz))
    x += sz + 8
strip.save(os.path.join(OUT, "icon-sizes.png"))
sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
master.save(os.path.join(OUT, "app.ico"), format="ICO", sizes=sizes)
print("wrote icon-1024.png, icon-preview.png, icon-sizes.png, app.ico")
