"""Turn a captured scve session (N.cmd / N.out files) into an animated SVG terminal.

The text is the real output; only the timing is compressed. Usage:
    python make_demo_svg.py DEMO_DIR OUT.svg
"""
import html
import re
import sys
from pathlib import Path

demo, out = Path(sys.argv[1]), Path(sys.argv[2])

PROMPT = "root@ubuntu:~# "
FONT = 13.5
CW = 8.1          # approx. monospace character width at FONT
LH = 19           # line height
PAD = 16
TOP = 40          # below the title bar
COLS = 104
ROWS = 21

# Scenes: list of (step, caption, max output lines). A new scene clears the screen.
SCENES = [
    [(1, "Find: vulnerable packages, ranked, with the fixing version", 6),
     (2, "Plan: what would change, and whether it can be rolled back", 7)],
    [(3, "Patch: a health check fails after the install -> automatic rollback", 10),
     (4, "The previous versions are back and nginx is still running", 3),
     (5, "Every change is a journaled transaction", 4)],
]


def squeeze(line):
    return re.sub(r" {3,}", "  ", line.rstrip())


def color(line):
    l = line.lower()
    if "rolled back" in l:
        return "#7ee787"
    if l.startswith("reason:") or l.startswith("detail:"):
        return "#f2cc60"
    if l.startswith(("high", "urgent")):
        return "#ffa198"
    if l.startswith("rollback: possible") or l == "active":
        return "#7ee787"
    return "#c9d1d9"


events = []   # (kind, text, row, start, color, caption)
t = 0.6
TYPE_CPS = 28  # characters per second when typing
for scene in SCENES:
    row = 0
    scene_items = []
    for step, caption, limit in scene:
        cmd = (demo / f"{step}.cmd").read_text().strip()
        lines = [squeeze(l) for l in (demo / f"{step}.out").read_text().splitlines() if l.strip()][:limit]
        type_time = len(cmd) / TYPE_CPS
        scene_items.append(("cmd", cmd, row, t, type_time, caption))
        t += type_time + 0.5
        row += 1
        for line in lines:
            scene_items.append(("out", line[:COLS], row, t, 0, caption))
            t += 0.12
            row += 1
        t += 2.2
    t += 1.5
    end = t
    events.append((scene_items, end))

TOTAL = t + 0.5
W = int(PAD * 2 + CW * (len(PROMPT) + COLS - 10))
H = TOP + PAD + LH * (ROWS + 2)


def kt(x):
    return f"{min(max(x / TOTAL, 0), 1):.4f}"


parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="Cascadia Mono, Consolas, Menlo, monospace" font-size="{FONT}">',
         f'<rect width="{W}" height="{H}" rx="10" fill="#0d1117"/>',
         f'<rect width="{W}" height="30" rx="10" fill="#161b22"/><rect y="20" width="{W}" height="10" fill="#161b22"/>',
         '<circle cx="18" cy="15" r="6" fill="#ff5f57"/><circle cx="38" cy="15" r="6" fill="#febc2e"/><circle cx="58" cy="15" r="6" fill="#28c840"/>',
         f'<text x="{W/2}" y="20" fill="#8b949e" text-anchor="middle" font-size="12">scve on Ubuntu 24.04 — real run, time compressed</text>',
         '<defs>']
clip_id = 0
body = []
scene_start = 0.0
for items, end in events:
    for kind, text, row, start, dur, caption in items:
        y = TOP + PAD + LH * (row + 1)
        show = (f'<animate attributeName="opacity" calcMode="discrete" dur="{TOTAL:.2f}s" repeatCount="indefinite" '
                f'values="0;1;0" keyTimes="0;{kt(start)};{kt(end)}"/>')
        if kind == "cmd":
            full = PROMPT + text
            px = PAD + CW * len(PROMPT)
            clip_id += 1
            parts.append(f'<clipPath id="c{clip_id}"><rect x="{px}" y="{y-FONT}" height="{LH}" width="0">'
                         f'<animate attributeName="width" dur="{TOTAL:.2f}s" repeatCount="indefinite" '
                         f'values="0;0;{CW*len(text)+2:.1f};{CW*len(text)+2:.1f}" keyTimes="0;{kt(start)};{kt(start+dur)};1"/></rect></clipPath>')
            body.append(f'<g opacity="0">{show}<text x="{PAD}" y="{y}" fill="#7ee787">{html.escape(PROMPT)}</text>'
                        f'<text x="{px}" y="{y}" fill="#e6edf3" clip-path="url(#c{clip_id})" xml:space="preserve">{html.escape(text)}</text></g>')
            # caption under the window title, shown from this command until the next one / scene end
            nxt = [s for k, _, _, s, _, _ in items if k == "cmd" and s > start]
            cap_end = nxt[0] if nxt else end
            body.append(f'<g opacity="0"><animate attributeName="opacity" calcMode="discrete" dur="{TOTAL:.2f}s" repeatCount="indefinite" '
                        f'values="0;1;0" keyTimes="0;{kt(start)};{kt(cap_end)}"/>'
                        f'<text x="{W-PAD}" y="{H-PAD}" fill="#58a6ff" text-anchor="end" font-size="13">{html.escape(caption)}</text></g>')
        else:
            body.append(f'<g opacity="0">{show}<text x="{PAD}" y="{y}" fill="{color(text)}" xml:space="preserve">{html.escape(text)}</text></g>')
parts.append("</defs>")
parts += body
parts.append("</svg>")
out.write_text("\n".join(parts), encoding="utf-8")
print(f"{out}: {W}x{H}, {TOTAL:.1f}s loop, {len(body)} elements")
