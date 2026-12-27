"""Takes the layers rendered by training/character_3d.py to the page: cut to what they hold, in WebP under vint/data,
with their places written in vint/data/character.js (between the ART marks).

    python training/character_pack.py DAY_DIR NIGHT_DIR        needs Pillow

The page draws in the units of the logo: the middle dot at (32, 34.5), the next one 9 units away."""
import json
import os
import re
import sys

from PIL import Image, ImageChops

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "vint", "data")
MID, STEP, LEAST = (32, 34.5), 9, 0.62

# a little more light on the fur: the dark screen stays dark, and white keeps its shades
LIGHT = [round(255 * (1 - (1 - v / 255) ** (1 + 0.62 * min(1, v / 110)))) for v in range(256)]


def layers(folder, light):
    """The parts of a folder, each as large as the whole picture, the two front paws apart."""
    pictures = {}
    for n in ("tail", "body", "ear-l", "ear-r", "head", "paws"):
        shaded, alone = (Image.open(os.path.join(folder, f"{n}{x if n != 'paws' else ''}.png")).convert("RGBA") for x in ("", "-alone"))
        # the shadow of the other parts, never darker than six tenths of the part's own light
        floor = Image.eval(alone.convert("RGB"), lambda v: round(v * LEAST))
        colours = Image.eval(ImageChops.lighter(shaded.convert("RGB"), floor), lambda v: light[v])
        pictures[n] = Image.merge("RGBA", (*colours.split(), ImageChops.lighter(shaded.getchannel("A"), alone.getchannel("A"))))
    paws = pictures.pop("paws")
    w, h = paws.size
    lone = Image.eval(paws.getchannel("A"), lambda a: 255 if a > 40 else 0)
    left, _, right, bottom = lone.getbbox()  # cut where they touch: the column with the least fur between them
    columns = range(left + (right - left) * 2 // 5, left + (right - left) * 3 // 5)
    middle = min(columns, key=lambda x: sum(lone.crop((x, 0, x + 1, bottom)).histogram()[255:]))
    for name, box in (("paw-l", (0, 0, middle, h)), ("paw-r", (middle, 0, w, h))):
        half = Image.new("RGBA", (w, h))
        half.paste(paws.crop(box), box[:2])
        pictures[name] = half
    return pictures


def main(day, night):
    with open(os.path.join(day, "map.json")) as f:
        (x1, y1), (x3, _) = json.load(f)
    sets = {"": layers(day, LIGHT), "night-": layers(night, range(256))}
    w, h = sets[""]["head"].size
    unit = 2 * STEP / ((x3 - x1) * w)  # units of the drawing in a pixel
    left, top = MID[0] - (x1 + x3) / 2 * w * unit, MID[1] - y1 * h * unit
    art, total = {}, 0
    for name in sets[""]:
        boxes = [s[name].getchannel("A").point(lambda a: 255 if a > 3 else 0).getbbox() for s in sets.values()]
        box = (*(min(b[i] for b in boxes) for i in (0, 1)), *(max(b[i] for b in boxes) for i in (2, 3)))  # one place for both
        for kind, s in sets.items():
            path = os.path.join(DATA, f"cat-{kind}{name}.webp")
            s[name].crop(box).save(path, "WEBP", quality=88, alpha_quality=92, method=6)
            total += os.path.getsize(path)
        art[name] = [round(v, 2) for v in (left + box[0] * unit, top + box[1] * unit, (box[2] - box[0]) * unit, (box[3] - box[1]) * unit)]
    path = os.path.join(DATA, "character.js")
    with open(path, encoding="utf-8") as f:
        text = f.read()
    text, n = re.subn(r"(/\* ART \*/).*?(/\* END \*/)", lambda m: m.group(1) + " " + json.dumps(art) + " " + m.group(2), text, flags=re.S)
    if n != 1:
        sys.exit("no ART marks in character.js")
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    print(art, f"{total / 1000:.0f} kB in all")


if __name__ == "__main__":
    main(*sys.argv[1:3])
