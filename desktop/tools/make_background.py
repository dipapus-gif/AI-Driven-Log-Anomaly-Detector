"""Build the desktop backgrounds from the Selene Earthrise layers.

Usage: python3 make_background.py <layers_dir> <assets_dir>
Composites sky, earth, moonscape, frame, astronaut, ground, then grades toward black and purple.
Writes space.jpg (sign-in, 2400 wide) and space-dashboard.jpg (dimmed, 1280 wide).
"""
import sys
from pathlib import Path

import numpy as np
from PIL import Image, ImageFilter

ORDER = ["sky", "earth", "moonscape", "frame", "astronaut", "ground"]


def composite(layers):
    base = Image.open(layers / "sky.webp").convert("RGBA")
    for name in ORDER[1:]:
        base = Image.alpha_composite(base, Image.open(layers / f"{name}.webp").convert("RGBA"))
    return base.convert("RGB")


def grade(im, strength=1.0, vignette=True):
    a = np.asarray(im, dtype=np.float32) / 255.0
    lum = (a * [0.2126, 0.7152, 0.0722]).sum(axis=2, keepdims=True)
    shadow = np.clip(1.0 - lum * 2.2, 0, 1) ** 1.5      # strongest in the darks
    violet = np.array([0.30, 0.10, 0.55], dtype=np.float32)
    a = a * (1 - 0.55 * shadow * strength) + violet * lum * 0.9 * shadow * strength
    # nudge the navy sky and the dark rock toward violet; the bright Earth (high luminance) is left alone
    sky = np.clip(1.0 - lum * 3.0, 0, 1)
    a[..., 0] = a[..., 0] + a[..., 2] * 0.55 * sky[..., 0] * strength
    a[..., 1] = a[..., 1] * (1 - 0.18 * sky[..., 0] * strength)
    a = np.clip(a, 0, 1)
    a = a * (1 - 0.06 * strength) + np.array([0.20, 0.06, 0.35], dtype=np.float32) * 0.06 * strength
    if not vignette:
        return Image.fromarray((np.clip(a, 0, 1) * 255).astype(np.uint8))
    h, w = a.shape[:2]
    y, x = np.mgrid[0:h, 0:w].astype(np.float32)
    d = np.sqrt(((x - w / 2) / (w / 2)) ** 2 + ((y - h / 2) / (h / 2)) ** 2)
    a *= (1 - 0.55 * np.clip(d - 0.45, 0, 1) ** 1.4)[..., None]
    return Image.fromarray((np.clip(a, 0, 1) * 255).astype(np.uint8))


def main(layers, out):
    img = grade(composite(Path(layers)))
    out = Path(out)
    img.save(out / "space.jpg", quality=82, optimize=True, progressive=True)
    dash = img.resize((1280, round(1280 * img.height / img.width)), Image.LANCZOS).filter(ImageFilter.GaussianBlur(3))
    dash = Image.fromarray((np.asarray(dash, dtype=np.float32) * 0.45).astype(np.uint8))
    dash.save(out / "space-dashboard.jpg", quality=78, optimize=True)


if __name__ == "__main__":
    main(*sys.argv[1:3])
