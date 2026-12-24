"""Regression check for the upstream Pillow ImageMath integer-overflow fix."""
from __future__ import annotations

import subprocess
import sys


def test_pillow_image_math_int32_min_division_and_modulo_are_safe():
    program = """
from PIL import Image, ImageMath
minimum = Image.new('I', (1, 1), -(2**31))
negative_one = Image.new('I', (1, 1), -1)
division = ImageMath.lambda_eval(
    lambda args: args['minimum'] / args['negative_one'],
    minimum=minimum, negative_one=negative_one,
)
modulo = ImageMath.lambda_eval(
    lambda args: args['minimum'] % args['negative_one'],
    minimum=minimum, negative_one=negative_one,
)
assert division.getpixel((0, 0)) == -(2**31)
assert modulo.getpixel((0, 0)) == 0
"""
    result = subprocess.run(
        [sys.executable, "-c", program],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert result.returncode == 0, (
        "Pillow ImageMath INT32_MIN/-1 regression check failed: "
        f"{result.stderr[-1000:]}"
    )
