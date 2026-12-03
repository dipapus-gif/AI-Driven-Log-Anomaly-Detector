"""Build the website's Earthrise backgrounds (wide for desktop, tall crop for phones).

Usage: python3 tools/make_web_background.py <selene_layers_dir> web/bg
Reuses the grading from desktop/tools/make_background.py.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "desktop" / "tools"))
from make_background import composite, grade  # noqa: E402
from PIL import Image  # noqa: E402


def main(layers, out):
    img = grade(composite(Path(layers)))
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    wide = img.resize((1920, round(1920 * img.height / img.width)), Image.LANCZOS)
    wide.save(out / "earthrise.jpg", quality=76, optimize=True, progressive=True)
    tall = img.crop((1000, 0, 2050, img.height)).resize((780, round(780 * img.height / 1050)), Image.LANCZOS)
    tall.save(out / "earthrise-m.jpg", quality=74, optimize=True, progressive=True)


if __name__ == "__main__":
    main(*sys.argv[1:3])
