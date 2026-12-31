"""Draws the letters into font.h and, for the look of a 16-bit game, pixel_font.h: python3 make_font.py
DejaVu Sans (a free font), and X11's bold 8x13 (public domain)."""
import gzip, io
from PIL import Image, ImageDraw, ImageFont, PcfFontFile

W, H, CW = 256, 128, 16


def write(path, of, name, letter):  # letter draws one at a place, and returns how wide it is
    img, adv = Image.new("L", (W, H)), []
    d = ImageDraw.Draw(img)
    for i in range(96):  # 32 to 127; the last is a full block, for panels
        x, y = i % 16 * CW, i // 16 * 18
        if i == 95:
            d.rectangle([x, y, x + 15, y + 17], fill=255)
            adv.append(16)
        else:
            adv.append(letter(img, d, x, y, 32 + i))
    data = img.tobytes()
    with open(path, "w") as o:
        o.write(f"// Made by make_font.py from {of}. Letters of 16 x 18 pixels, 16 in a row.\n#pragma once\n")
        o.write("constexpr unsigned char k%sAdvance[96] = {%s};\n" % (name, ",".join(map(str, adv))))
        o.write("constexpr unsigned char k%sFont[%d] = {\n" % (name, len(data)))
        for i in range(0, len(data), 64):
            o.write(",".join(map(str, data[i:i + 64])) + ",\n")
        o.write("};\n")


sans = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 13)
glyph = PcfFontFile.PcfFontFile(io.BytesIO(gzip.open("/usr/share/fonts/X11/misc/8x13B-ISO8859-1.pcf.gz").read())).glyph


def smooth(img, d, x, y, c):
    d.text((x + 1, y + 1), chr(c), font=sans, fill=255)
    return round(sans.getlength(chr(c)))


def pixel(img, d, x, y, c):
    (dx, _), (left, top, _, _), _, g = glyph[c]
    if g.width and g.height:
        img.paste(g.convert("L"), (x + left, y + 13 + top))
    return dx


write("font.h", "DejaVu Sans", "", smooth)
write("pixel_font.h", "X11's bold 8x13", "Pixel", pixel)
