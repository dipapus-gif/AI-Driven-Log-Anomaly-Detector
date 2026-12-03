"""Build the website's moving Earthrise scene: six graded layers, wide for desktop and a tall crop for phones.

Usage: python3 tools/make_web_layers.py <selene_layers_dir> web/bg/layers
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "desktop" / "tools"))
from make_background import ORDER, grade  # noqa: E402
from PIL import Image  # noqa: E402


def graded(path):
    im = Image.open(path).convert("RGBA")
    rgb = grade(im.convert("RGB"), vignette=False)
    rgb.putalpha(im.getchannel("A"))
    return rgb


def main(layers, out):
    layers, out = Path(layers), Path(out)
    for size in ("d", "m"):
        (out / size).mkdir(parents=True, exist_ok=True)
    for name in ORDER:
        im = graded(layers / "d" / f"{name}.webp")
        wide = im.resize((1600, round(1600 * im.height / im.width)), Image.LANCZOS)
        wide.save(out / "d" / f"{name}.webp", quality=72, method=6)
        tall = im.crop((1000, 0, 2050, im.height)).resize((700, round(700 * im.height / 1050)), Image.LANCZOS)
        tall.save(out / "m" / f"{name}.webp", quality=70, method=6)


if __name__ == "__main__":
    main(*sys.argv[1:3])
