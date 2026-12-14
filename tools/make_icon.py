"""Draws Wardline's app icon (a clay shield crossed by a single 'ward line')
and writes logo.ico (multi-size) and logo.png. Run: python tools/make_icon.py"""

from PIL import Image, ImageDraw, ImageFilter
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
S = 1024  # draw large, downsample for crisp edges

CLAY = (193, 97, 61)
CLAY_DARK = (150, 70, 42)
PAPER = (250, 246, 238)


def shield(scale, ox, oy):
    def bez(p0, p1, p2, p3, n=48):
        out = []
        for i in range(n + 1):
            t = i / n
            a, b, c, d = (1 - t) ** 3, 3 * (1 - t) ** 2 * t, 3 * (1 - t) * t ** 2, t ** 3
            out.append((a * p0[0] + b * p1[0] + c * p2[0] + d * p3[0],
                        a * p0[1] + b * p1[1] + c * p2[1] + d * p3[1]))
        return out

    # Classic heater shield: gently arched top, straight sides, curved base to a point.
    right = bez((0.50, 0.10), (0.62, 0.15), (0.74, 0.18), (0.84, 0.19))
    right += bez((0.84, 0.19), (0.84, 0.30), (0.84, 0.42), (0.84, 0.50))
    right += bez((0.84, 0.50), (0.84, 0.72), (0.68, 0.85), (0.50, 0.93))
    left = [(1 - x, y) for x, y in reversed(right)]
    pts = right + left
    return [(ox + x * scale, oy + y * scale) for x, y in pts]


def draw() -> Image.Image:
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    # soft shadow
    sh = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(sh).polygon(shield(S, 0, 18), fill=(60, 30, 10, 90))
    img.alpha_composite(sh.filter(ImageFilter.GaussianBlur(22)))
    d = ImageDraw.Draw(img)
    d.polygon(shield(S, 0, 0), fill=CLAY)
    # inner panel, slightly darker on the lower half for depth
    inner = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    di = ImageDraw.Draw(inner)
    di.polygon([(x * 0.84 + S * 0.08, y * 0.84 + S * 0.075) for x, y in shield(S, 0, 0)], fill=CLAY_DARK + (110,))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rectangle([0, int(S * 0.52), S, S], fill=255)
    img.alpha_composite(Image.composite(inner, Image.new("RGBA", (S, S)), mask))
    # the ward line
    y = int(S * 0.50)
    d.rounded_rectangle([int(S * 0.31), y - 34, int(S * 0.69), y + 34], radius=34, fill=PAPER)
    d.rounded_rectangle([int(S * 0.38), y + 78, int(S * 0.62), y + 122], radius=22, fill=PAPER + (150,))
    return img


def main():
    big = draw()
    big.resize((512, 512), Image.LANCZOS).save(os.path.join(ROOT, "logo.png"))
    sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    big.resize((256, 256), Image.LANCZOS).save(os.path.join(ROOT, "logo.ico"), sizes=[(s, s) for s in sizes])
    os.makedirs(os.path.join(ROOT, "app", "renderer"), exist_ok=True)
    big.resize((128, 128), Image.LANCZOS).save(os.path.join(ROOT, "app", "renderer", "icon.png"))
    print("wrote logo.ico, logo.png, app/renderer/icon.png")


if __name__ == "__main__":
    main()
