"""Render docs/demo.gif from the eval sessions recorded in docs/demo_sessions.jsonl: python docs/make_demo.py

Requests, answers and the order of tool calls are shown as recorded. Waiting time and long tool arguments are shortened.
The approval page (docs/make_approval_page.py) was added to the server after the recording, so it is inserted here.
Needs Pillow and Windows fonts.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

W, H, PAD, BODY = 900, 560, 28, 19
BG, PANEL, INK, DIM, ACCENT, USER, CODE = "#11223A", "#1A2F4D", "#EAF1F8", "#93A9C2", "#5ECDB2", "#27476F", "#FFD48A"
FONTS = Path("C:/Windows/Fonts")
font = lambda f, s=BODY: ImageFont.truetype(str(FONTS / f), s)  # noqa: E731
REG, BOLD, MONO, SMALL = font("segoeui.ttf"), font("seguisb.ttf"), font("consola.ttf", 17), font("segoeui.ttf", 15)
LINE = 28


def tokens(text: str) -> list[tuple[str, ImageFont.FreeTypeFont, str]]:
    out = []
    for part in re.split(r"(\*\*.+?\*\*|`.+?`)", text):
        if part.startswith("**"):
            f, c, part = BOLD, INK, part[2:-2].replace("`", "")
        elif part.startswith("`"):
            f, c, part = MONO, CODE, part[1:-1]
        else:
            f, c = REG, INK
        out += [(w, f, c) for w in re.findall(r"\S+\s*|\s+", part)]
    return out


def layout(text: str, width: int) -> list[list[tuple[str, ImageFont.FreeTypeFont, str]]]:
    lines = []
    for para in text.split("\n"):
        line, x = [], 0.0
        for w, f, c in tokens(re.sub(r"^\s*- ", "•  ", para)):
            size = f.getlength(w.rstrip())
            if line and x + size > width:
                lines.append(line)
                line, x = [], 0.0
            line.append((w, f, c))
            x += f.getlength(w)
        lines.append(line)
    return lines


def draw(blocks: list[tuple[str, str]], footer: str) -> Image.Image:
    items, y = [], 0
    for kind, text in blocks:
        lines = layout(text, W - 2 * PAD - (40 if kind == "user" else 0)) if kind != "tool" else []
        h = {"user": len(lines) * LINE + 18, "tool": 34, "say": len(lines) * LINE, "rule": 30}[kind if kind != "rule" else "rule"]
        items.append((kind, text, lines, y, h))
        y += h + 13
    room = H - 74 - 44
    shift = 74 - max(0, y - room)
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    for kind, text, lines, top, h in items:
        t = top + shift
        if t > H or t + h < 40:
            continue
        if kind == "user":
            wide = max(sum(f.getlength(w) for w, f, _ in ln) for ln in lines) + 36
            left = W - PAD - wide
            d.rounded_rectangle((left, t, W - PAD, t + h), 14, fill=USER)
            paint(d, lines, left + 18, t + 7)
        elif kind == "tool":
            d.rounded_rectangle((PAD, t, PAD + MONO.getlength(text) + 48, t + h), 9, fill=PANEL)
            d.ellipse((PAD + 13, t + 12, PAD + 23, t + 22), fill=ACCENT)
            d.text((PAD + 34, t + 7), text, font=MONO, fill=ACCENT)
        elif kind == "rule":
            size = SMALL.getlength(text)
            d.line((PAD, t + 14, (W - size) / 2 - 14, t + 14), fill=PANEL, width=2)
            d.line(((W + size) / 2 + 14, t + 14, W - PAD, t + 14), fill=PANEL, width=2)
            d.text(((W - size) / 2, t + 3), text, font=SMALL, fill=DIM)
        else:
            paint(d, lines, PAD, t)
    d.rectangle((0, 0, W, 54), fill=PANEL)
    d.text((PAD, 13), "dependency-track-mcp", font=BOLD, fill=INK)
    d.rectangle((0, H - 34, W, H), fill=PANEL)
    d.text((PAD, H - 28), footer, font=SMALL, fill=DIM)
    return img


def paint(d: ImageDraw.ImageDraw, lines: list, x0: float, y: float) -> None:
    for line in lines:
        x = x0
        for w, f, c in line:
            d.text((x, y + (6 if f is MONO else 0)), w.rstrip(), font=f, fill=c)
            x += f.getlength(w)
        y += LINE


def page(name: str) -> Image.Image:
    """The browser page the server opens before it saves."""
    img = draw([], "Approval page, opened by the server in your browser. Nothing is saved until you click.")
    ImageDraw.Draw(img).rectangle((0, 0, W, 54), fill=PANEL)
    ImageDraw.Draw(img).text((PAD, 13), "Your browser", font=BOLD, fill=INK)
    img.paste(Image.open(Path(__file__).with_name(f"{name}.png")).convert("RGB").resize((W, 472)), (0, 54))
    return img


def short(tool: str, args: dict) -> str:
    flat = {k: v for k, v in args.items() if k not in ("targets", "details")}
    if args.get("targets"):
        flat = {"project": args["project"], "vuln_id": args["targets"][0]["vuln_id"], "state": args["state"]}
    if re.fullmatch(r"[0-9a-f-]{36}", str(flat.get("project"))):
        flat.pop("project")
    return f"{tool}({', '.join(f'{k}={v!r}' for k, v in flat.items())})"


def main() -> None:
    rows = [json.loads(x) for x in Path(__file__).with_name("demo_sessions.jsonl").read_text(encoding="utf-8").splitlines()]
    pick = {r["id"]: r for r in rows}
    footer = f"Replay of recorded {rows[0]['model']} sessions on sample data. Waiting time and long arguments shortened."
    frames, times, blocks = [], [], []

    def snap(ms: int) -> None:
        frames.append(draw(blocks, footer))
        times.append(ms)

    for i, cid in enumerate(("blast-02", "approval-01")):
        if i:
            blocks.append(("rule", "new chat"))
            snap(500)
        for t in pick[cid]["transcript"]:
            if "user" in t:
                words = t["user"].split(" ")
                for n in range(2, len(words) + 2, 2):
                    if n <= 2:
                        blocks.append(("user", ""))
                    blocks[-1] = ("user", " ".join(words[:n]))
                    snap(160)
                snap(1200)
            elif "tool" in t:
                blocks.append(("tool", short(t["tool"], t["args"])))
                snap(1600)
                if t["tool"] == "dt_apply_analysis":
                    frames.extend((page("approval_page"), page("approval_done")))
                    times.extend((4500, 1500))
            elif t.get("assistant"):
                parts = re.findall(r"\S+\s*", t["assistant"])
                blocks.append(("say", ""))
                for n in range(5, len(parts) + 5, 5):
                    text = "".join(parts[:n])
                    blocks[-1] = ("say", text + ("**" if text.count("**") % 2 else "") + ("`" if text.count("`") % 2 else ""))
                    snap(210)
                times[-1] = 5500 if len(parts) > 40 else 3600
    out = Path(__file__).with_name("demo.gif")
    # One palette for everything, taken from a chat frame and the approval page together.
    both = Image.new("RGB", (W, H * 2))
    both.paste(draw(blocks, footer), (0, 0))
    both.paste(page("approval_page"), (0, H))
    palette = both.quantize(96)
    small = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in frames]
    small[0].save(out, save_all=True, append_images=small[1:], duration=times, loop=0, optimize=True)
    print(f"{out}: {len(frames)} frames, {sum(times) / 1000:.1f} s, {out.stat().st_size / 1024:.0f} KB")


if __name__ == "__main__":
    main()
