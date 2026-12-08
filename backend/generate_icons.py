"""
Generates high-resolution cyber-defense shield icons for the Chrome extension.
"""

import os
from PIL import Image, ImageDraw

def create_shield_icon(size: int, output_path: str):
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    
    pad = int(size * 0.1)
    w = size - 2 * pad
    h = size - 2 * pad
    
    # Outer Shield Points
    shield_points = [
        (pad + w * 0.5, pad),                # Top Center
        (pad + w, pad + h * 0.25),          # Top Right
        (pad + w, pad + h * 0.65),          # Bottom Right curve
        (pad + w * 0.5, pad + h),           # Bottom Point
        (pad, pad + h * 0.65),              # Bottom Left curve
        (pad, pad + h * 0.25),              # Top Left
    ]
    
    # Deep Cyber Blue gradient fill
    draw.polygon(shield_points, fill=(15, 23, 42, 255), outline=(56, 189, 248, 255), width=max(1, int(size * 0.05)))
    
    # Inner glowing checkmark / lightning core
    check_points = [
        (pad + w * 0.30, pad + h * 0.52),
        (pad + w * 0.45, pad + h * 0.68),
        (pad + w * 0.72, pad + h * 0.36)
    ]
    draw.line(check_points, fill=(14, 165, 233, 255), width=max(2, int(size * 0.08)), joint="round")
    
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    img.save(output_path, "PNG")
    print(f"Generated {output_path} ({size}x{size})")

if __name__ == "__main__":
    base = os.path.join(os.path.dirname(__file__), "..", "extension", "icons")
    for s in [16, 48, 128]:
        create_shield_icon(s, os.path.join(base, f"icon{s}.png"))
