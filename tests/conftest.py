import pytest
from PIL import Image, ImageDraw

from tuuwa import keys


def make_image(path, seed=0, size=(128, 128)):
    img = Image.new("RGB", size, (20 + seed * 40 % 200, 90, 160))
    d = ImageDraw.Draw(img)
    # distinct structure per seed so perceptual hashes differ
    for i in range(6):
        x = (seed * 37 + i * 19) % size[0]
        y = (seed * 53 + i * 29) % size[1]
        d.ellipse([x, y, x + 30 + seed * 3, y + 22], fill=(255 - i * 30, (seed * 70) % 255, i * 40))
    d.rectangle([seed * 11 % 60, 70, seed * 11 % 60 + 50, 120], fill=(250, 250, 250))
    img.save(path)
    return path


@pytest.fixture
def home(tmp_path):
    root = keys.home(tmp_path / "tuuwa")
    keys.init_subject(root, "mitch")
    return root


@pytest.fixture
def photo(tmp_path):
    return make_image(tmp_path / "photo.png", seed=1)


@pytest.fixture
def other(tmp_path):
    return make_image(tmp_path / "other.png", seed=5)
