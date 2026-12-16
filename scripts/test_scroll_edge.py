"""Validate RustClip against real Edge wheel frames and a native page reference.

Run with Python, Playwright and the installed Microsoft Edge browser.
The browser has an independent, temporary profile and never takes focus.
"""
import os
from pathlib import Path
import subprocess
import tempfile

from playwright.sync_api import sync_playwright


def record(folder: Path) -> None:
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="msedge", headless=True)
        page = browser.new_page(viewport={"width": 1080, "height": 760})
        page.goto(
            "https://docs.python.org/3/tutorial/introduction.html",
            timeout=30000, wait_until="domcontentloaded",
        )
        page.evaluate("document.fonts.ready")
        page.mouse.move(725, 360)
        page.mouse.wheel(0, 400)
        page.wait_for_timeout(800)
        area = dict(x=324, y=0, width=728, height=742)
        page.screenshot(
            path=folder / "ref.png", full_page=True,
            clip={**area, "y": 400, "height": 2182},
        )
        offsets = []
        steps = [120, 240, 360] * 2
        for i, delta in enumerate([0, *steps, *(-v for v in reversed(steps))]):
            if delta:
                page.mouse.wheel(0, delta)
                page.wait_for_timeout(600)
            offsets.append(page.evaluate("window.scrollY"))
            page.screenshot(path=folder / f"back{i}.png", clip=area)
        print("Edge", browser.version, offsets, flush=True)
        assert offsets == [
            400, 520, 760, 1120, 1240, 1480, 1840,
            1480, 1240, 1120, 760, 520, 400,
        ]
        browser.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        record(Path(directory))
        subprocess.run(
            [
                "cargo", "test", "--offline", "--locked", "-p", "clip-win32",
                "longshot::capture::samples::real_frames", "--", "--ignored", "--nocapture",
            ],
            cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "RC_SAMPLES": directory},
            check=True,
        )
