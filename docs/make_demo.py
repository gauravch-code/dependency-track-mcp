"""Render docs/demo.gif from the conversation recorded by docs/record_demo.py: python docs/make_demo.py

Requests, answers and the order of tool calls are shown as recorded. Waiting time and long tool arguments are shortened,
and only some of the code lines the tool returned are drawn. The approval page (docs/make_approval_page.py) was off while
recording, because nobody was there to click, so it is inserted here.
Needs Pillow and Windows fonts.
"""

from __future__ import annotations

import json
import re
from functools import cache
from pathlib import Path
from typing import Any

from PIL import Image, ImageChops, ImageDraw, ImageFont

HERE = Path(__file__).parent
W, H, TOP, FOOT, PAD, LINE = 1000, 624, 68, 34, 32, 31
BG, PANEL, INK, DIM, ACCENT, USER, CODE = "#11223A", "#1A2F4D", "#EAF1F8", "#9DB2C9", "#5ECDB2", "#27476F", "#FFD48A"
MARK = "#5A3B2E"  # behind the lines that matter
REG, BOLD, MONO = "segoeui.ttf", "seguisb.ttf", "consola.ttf"
STEPS = ("Ask if it is really exploitable", "The AI proposes a change", "You decide, in your browser")
Token = tuple[str, str, int, str]


@cache
def font(name: str, size: float) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(f"C:/Windows/Fonts/{name}", round(size))


def width(text: str, name: str, size: int) -> float:
    return font(name, size * 4).getlength(text) / 4  # measured large, so line breaks don't depend on the scale


def tokens(text: str) -> list[Token]:
    out: list[Token] = []
    for part in re.split(r"(\*\*.+?\*\*|`.+?`)", text):
        if part.startswith("**"):
            style, part = (BOLD, 21, INK), part[2:-2].replace("`", "")
        elif part.startswith("`"):
            style, part = (MONO, 19, CODE), part[1:-1]
        else:
            style = (REG, 21, INK)
        out += [(w, *style) for w in re.findall(r"\S+\s*|\s+", part)]
    return out


def layout(text: str, room: float) -> list[list[Token]]:
    lines = []
    for para in re.sub(r"\n\n(?=- )", "\n", text).split("\n"):
        line: list[Token] = []
        x = 0.0
        for tok in tokens(re.sub(r"^\s*- ", "•  ", para)):
            if line and x + width(tok[0].rstrip(), tok[1], tok[2]) > room:
                lines.append(line)
                line, x = [], 0.0
            line.append(tok)
            x += width(tok[0], tok[1], tok[2])
        lines.append(line)
    return lines


class Canvas:
    """Draws in 1000 x 624 units at any scale: 1 for the GIF, 2 for a sharp video."""

    def __init__(self, k: float, color: str = BG):
        self.k, self.img = k, Image.new("RGB", (round(W * k), round(H * k)), color)
        self.d = ImageDraw.Draw(self.img)

    def box(self, x0, y0, x1, y1, fill, r=0.0):
        self.d.rounded_rectangle([v * self.k for v in (x0, y0, x1, y1)], r * self.k, fill=fill)

    def text(self, x, y, s, name=REG, size=21, fill=INK, anchor="la"):
        self.d.text((x * self.k, y * self.k), s, font=font(name, size * self.k), fill=fill, anchor=anchor)

    def lines(self, lines, x0, y):
        for line in lines:
            x = x0
            for word, name, size, color in line:
                self.text(x, y + 23, word.rstrip(), name, size, color, "ls")
                x += width(word, name, size)
            y += LINE if line else LINE * 0.45

    def frame(self, step: int, footer: str):
        self.box(0, 0, W, TOP, PANEL)
        self.box(PAD, 18, PAD + 32, 50, ACCENT, 16)
        self.text(PAD + 16, 34, str(step + 1), BOLD, 19, BG, "mm")
        self.text(PAD + 46, 34, STEPS[step], BOLD, 23, INK, "lm")
        for i in range(len(STEPS)):
            self.box(W - PAD - 34 * (3 - i) + 8, 31, W - PAD - 34 * (2 - i), 37, ACCENT if i <= step else USER, 3)
        self.box(0, H - FOOT, W, H, PANEL)
        self.text(PAD, H - FOOT / 2, footer, REG, 15, DIM, "lm")


def tall(lines) -> float:
    return sum(LINE if ln else LINE * 0.45 for ln in lines)


def code_rows(result: str) -> list[tuple[str, bool]]:
    """The recorded lines from where input comes in to the vulnerable call: (text, highlighted)."""
    found = {e["at"].split(":")[0].rsplit("/", 1)[-1]: e["code"].split("\n") for e in json.loads(result)["code"]["code_around"]}
    rows = []
    for name, first, marks in (("GreetingController.java", "@PostMapping", ("@RequestParam", "render(")), ("MailTemplates.java", "String render", ("replace(",))):
        rows.append((name, False))
        start = next(i for i, line in enumerate(found[name]) if first in line)
        for line in found[name][start:]:
            number, text = line.split(": ", 1) if ": " in line else (line.rstrip(":"), "")
            if text.strip() in ("}", ""):
                break
            rows.append((f"{number:>3}  {text[4:]}", any(m in text for m in marks)))
    return rows


def chat(k: float, step: int, blocks: list[tuple[str, str]], footer: str) -> Image.Image:
    c, y, items = Canvas(k), 0.0, []
    for kind, text in blocks:
        lines = layout(text, W - 2 * PAD - (40 if kind == "user" else 0)) if kind in ("user", "say") else []
        h = {"user": tall(lines) + 20, "tool": 38, "say": tall(lines), "code": 28 * len(text) + 24}[kind]
        items.append((kind, text, lines, y, h))
        y += h + 14
    shift = TOP + 20 - max(0.0, y - (H - TOP - FOOT - 24))
    for kind, text, lines, top, h in items:
        t = top + shift
        if kind == "user":
            left = W - PAD - max(sum(width(w, n, s) for w, n, s, _ in ln) for ln in lines) - 36
            c.box(left, t, W - PAD, t + h, USER, 15)
            c.lines(lines, left + 18, t + 9)
        elif kind == "tool":
            c.box(PAD, t, PAD + width(text, MONO, 18) + 52, t + h, PANEL, 9)
            c.box(PAD + 14, t + 14, PAD + 24, t + 24, ACCENT, 5)
            c.text(PAD + 36, t + h / 2, text, MONO, 18, ACCENT, "lm")
        elif kind == "code":
            c.box(PAD, t, W - PAD, t + h, "#0B1829", 9)
            for i, (row, marked) in enumerate(text):
                y0 = t + 12 + 28 * i
                if marked:
                    c.box(PAD + 6, y0, W - PAD - 6, y0 + 28, MARK)
                title = row.endswith(".java")
                c.text(PAD + 18, y0 + 14, row, BOLD if title else MONO, 17, ACCENT if title else INK if marked else DIM, "lm")
        else:
            c.lines(lines, PAD, t)
    c.frame(step, footer)
    return c.img


@cache
def screenshot(name: str) -> Image.Image:
    return Image.open(HERE / f"{name}.png").convert("RGB")


def save_button() -> tuple[float, float]:
    """The middle of the green button (#2a8f70 in approval_page.py), in page units."""
    img = screenshot("approval_page")
    green = Image.new("RGB", img.size, "#2a8f70")
    other = ImageChops.difference(img, green).convert("L").point(lambda v: 0 if v else 255)
    x0, y0, x1, y1 = other.getbbox()
    return (x0 + x1) / 2 * W / img.width, (y0 + y1) / 2 * W / img.width


def browser(k: float, name: str, cursor: tuple[float, float] | None = None, click: bool = False) -> Image.Image:
    c = Canvas(k)
    c.img.paste(screenshot(name).resize((round(W * k), round((H - TOP - FOOT) * k)), Image.Resampling.LANCZOS), (0, round(TOP * k)))
    c.frame(2, "The server opens this page. Nothing is saved until you click.")
    if cursor:
        x, y = cursor[0], cursor[1] + TOP
        if click:
            c.d.ellipse([v * k for v in (x - 24, y - 24, x + 24, y + 24)], outline="#FFFFFF", width=round(4 * k))
        arrow = [(0, 0), (0, 27), (6.5, 21), (11, 31), (16, 29), (11.5, 19), (20, 19)]
        c.d.polygon([((x + a) * k, (y + b) * k) for a, b in arrow], fill="#FFFFFF", outline="#000000", width=round(1.6 * k))
    return c.img


def card(k: float, title: list[str], lines: list[tuple[str, str, int, str]]) -> Image.Image:
    c = Canvas(k)
    c.box(0, 0, W, 8, ACCENT)
    y = 178 - 30 * (len(title) - 1) if len(lines) > 2 else 215
    for t in title:
        c.text(W / 2, y, t, BOLD, 45, INK, "mm")
        y += 60
    y += 18
    for text, name, size, color in lines:
        if name == MONO:
            half = width(text, MONO, size) / 2 + 24
            c.box(W / 2 - half, y - 26, W / 2 + half, y + 26, PANEL, 10)
        c.text(W / 2, y, text, name, size, color, "mm")
        y += 62
    return c.img


def short(tool: str, args: dict) -> str:
    flat = {k: v for k, v in args.items() if k in ("project", "vuln_id", "confirmation_token")}
    if args.get("targets"):
        flat = {"vuln_id": args["targets"][0]["vuln_id"], "state": args["state"]}
    return f"{tool}({', '.join(f'{k}={v!r}' for k, v in flat.items())})"


def frames(k: float) -> list[tuple[Image.Image, int]]:
    session = json.loads((HERE / "demo_sessions.jsonl").read_text(encoding="utf-8").splitlines()[0])
    turns: list[list[dict]] = []
    for t in session["transcript"]:
        if "user" in t:
            turns.append([])
        turns[-1].append(t)
    footer = f"Replay of a recorded {session['model']} conversation on sample data, waiting times shortened."
    out = [(card(k, ["Is that vulnerability", "really exploitable?"], [("Ask your AI assistant to check your code", REG, 25, DIM)]), 2400)]
    for step, scene in enumerate((turns[0], turns[1] + turns[2])):
        blocks: list[tuple[str, Any]] = []
        now = step

        def snap(ms: int) -> None:
            out.append((chat(k, now, blocks, footer), ms))  # noqa: B023

        for t in scene:
            if "user" in t:
                words = t["user"].split(" ")
                blocks.append(("user", ""))
                for n in range(2, len(words) + 2, 2):
                    blocks[-1] = ("user", " ".join(words[:n]))
                    snap(150)
                snap(900)
            elif "tool" in t:
                blocks.append(("tool", short(t["tool"], t["args"])))
                snap(1000)
                if t["tool"] == "dt_check_exploitability":
                    blocks.append(("code", code_rows(t["result"])))
                    snap(5000)
                if t["tool"] == "dt_apply_analysis":
                    now = 2
                    bx, by = save_button()
                    sx, sy = 800.0, 450.0
                    out.append((browser(k, "approval_page", (sx, sy)), 2600))
                    for i in range(1, 8):
                        f = 1 - (1 - i / 7) ** 2
                        out.append((browser(k, "approval_page", (sx + (bx - sx) * f, sy + (by - sy) * f)), 90))
                    out.append((browser(k, "approval_page", (bx, by)), 700))
                    out.append((browser(k, "approval_page", (bx, by), click=True), 350))
                    out.append((browser(k, "approval_done", (bx, by)), 1500))
            elif t.get("assistant"):
                parts = re.findall(r"\S+\s*", t["assistant"])
                blocks.append(("say", ""))
                bullets = t["assistant"].rfind("\n- ")
                pause = len(re.findall(r"\S+\s*", t["assistant"][: t["assistant"].find("\n\n", bullets)])) if bullets > 0 else 0
                for n in sorted({*range(7, len(parts), 7), len(parts), pause} - {0}):  # stop to read where the list ends
                    text = "".join(parts[:n])
                    blocks[-1] = ("say", text + ("**" if text.count("**") % 2 else "") + ("`" if text.count("`") % 2 else ""))
                    snap(5000 if n == pause else 170)
                out[-1] = (out[-1][0], 3000)
    end = [("uvx dependency-track-mcp", MONO, 26, ACCENT), ("or one-click install for Claude Desktop", REG, 23, INK),
           ("github.com/gauravch-code/dependency-track-mcp", REG, 21, DIM)]
    out.append((card(k, ["Nothing is saved", "until you say yes"], end), 3800))
    return out


def main() -> None:
    shots = frames(1)
    pages = [i for i, (_, ms) in enumerate(shots) if ms >= 2400]
    both = Image.new("RGB", (W, H * len(pages)))  # one palette for all kinds of frame, so nothing flickers
    for n, i in enumerate(pages):
        both.paste(shots[i][0], (0, H * n))
    palette = both.quantize(128)
    small = [img.quantize(palette=palette, dither=Image.Dither.NONE) for img, _ in shots]
    out = HERE / "demo.gif"
    small[0].save(out, save_all=True, append_images=small[1:], duration=[ms for _, ms in shots], loop=0, optimize=True)
    print(f"{out.name}: {len(shots)} frames, {sum(ms for _, ms in shots) / 1000:.1f} s, {out.stat().st_size / 1024:.0f} KB")


if __name__ == "__main__":
    main()
