"""Draws the letters of DejaVu Sans (a free font) into font.h: python3 make_font.py [font.ttf]"""
import sys
from PIL import Image, ImageDraw, ImageFont

f = ImageFont.truetype(sys.argv[1] if len(sys.argv) > 1 else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 13)
W, H, CW = 256, 128, 16
img, adv = Image.new("L", (W, H)), []
d = ImageDraw.Draw(img)
for i in range(96):  # 32 to 127; the last is a full block, for panels
    x, y = i % 16 * CW, i // 16 * 18
    if i == 95:
        d.rectangle([x, y, x + 15, y + 17], fill=255)
        adv.append(16)
    else:
        d.text((x + 1, y + 1), chr(32 + i), font=f, fill=255)
        adv.append(round(f.getlength(chr(32 + i))))
data = img.tobytes()
with open("font.h", "w") as o:
    o.write("// Made by make_font.py from DejaVu Sans. Letters of 16 x 18 pixels, 16 in a row.\n#pragma once\n")
    o.write("constexpr unsigned char kAdvance[96] = {%s};\n" % ",".join(map(str, adv)))
    o.write("constexpr unsigned char kFont[%d] = {\n" % len(data))
    for i in range(0, len(data), 64):
        o.write(",".join(map(str, data[i:i + 64])) + ",\n")
    o.write("};\n")
