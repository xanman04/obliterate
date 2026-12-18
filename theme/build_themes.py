#!/usr/bin/env python3
"""Build obl's greyscale themes and check their contrast (WCAG 2.x).

    python3 theme/build_themes.py            write theme/obl.json and theme/obl-light.json, then check
    python3 theme/build_themes.py --check    only check the files already on disk

Colours are greys only (no hue). The page background is "transparent" so
the terminal's own (translucent) background shows; dialogs get a solid #111111. Edit the greys in DARK / LIGHT
below (or the JSON directly) and run again. Format: the new-design theme document of the TUI (see docs/ui.md).
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
STEPS = (100, 200, 300, 400, 500, 600, 700, 800, 900)
# neutral scale, steps 100..900: 100 = text .. 900 = page. In light mode the scale runs the other way round.
DARK = ["#f2f2f2", "#c6c6c6", "#8e8e8e", "#4a4a4a", "#333333", "#262626", "#1c1c1c", "#161616", "#111111"]
LIGHT = ["#141414", "#3a3a3a", "#5e5e5e", "#a8a8a8", "#cccccc", "#dedede", "#e8e8e8", "#f1f1f1", "#fafafa"]
PAGE = {"dark": "#111111", "light": "#fafafa"}  # only used by the contrast check: the real page is transparent


def hues(mode):
    gray = dict(zip(map(str, STEPS), DARK if mode == "dark" else LIGHT))
    bright = dict(gray)
    bright["400"] = gray["100"]  # accent / interactive colour: the brightest grey
    out = {"gray": gray, "bright": bright, "accent": "$hue.bright", "interactive": "$hue.bright", "neutral": "$hue.gray"}
    # categorical (agent/subagent) colours are four greys of different brightness
    for name, step in (("ink", "100"), ("txt", "200"), ("dim", "300"), ("mid", "300")):
        scale = dict(gray)
        scale["400"] = gray[step]
        out[name] = scale
    return out


def tokens(mode):
    g = DARK if mode == "dark" else LIGHT
    ink, txt, dim, faint, c500, c600, c700 = g[0], g[1], g[2], g[3], g[4], g[5], g[6]
    soft = "#9a9a9a" if mode == "dark" else "#4a4a4a"
    inv_fg = PAGE["dark"] if mode == "dark" else "#ffffff"
    return {
        "text": {
            "base": ink, "muted": dim, "faint": faint,
            "action": {
                "primary": {"base": txt, "$disabled": faint, "$focused": inv_fg, "$selected": ink},
                "secondary": {"base": dim, "$hovered": ink, "$focused": ink},
                "destructive": {"base": inv_fg, "$disabled": dim},
            },
            "formfield": {"base": ink, "$hovered": ink, "$focused": ink, "$pressed": ink, "$disabled": dim, "$selected": ink},
            # no hue: levels are told apart by inverse video and glyphs (see docs/ui.md)
            "feedback": {k: {"base": ink} for k in ("error", "warning", "success", "info")},
        },
        "background": {
            "base": "transparent",
            "selection": c500,
            "raised": {"base": c700, "high": c600, "max": c500},
            "action": {
                "primary": {"base": "transparent", "$hovered": c600, "$focused": ink, "$selected": c600},
                "secondary": {"base": "transparent"},
                "destructive": {"base": ink},
            },
            "formfield": {"base": "transparent"},
            "feedback": {k: {"base": "transparent"} for k in ("error", "warning", "success", "info")},
        },
        "border": {"base": faint},
        "scrollbar": {"base": faint},
        "diff": {
            "text": {"added": ink, "removed": dim, "context": dim, "hunkHeader": dim},
            "background": {"added": c600, "removed": "transparent", "context": "transparent"},
            "highlight": {"added": ink, "removed": dim},
            "lineNumber": {"text": soft, "background": {"added": c600, "removed": "transparent"}},
        },
        "syntax": {
            "comment": soft, "keyword": ink, "function": ink, "variable": txt, "string": g[1] if mode == "dark" else "#4a4a4a",
            "number": ink, "type": ink, "operator": soft, "punctuation": soft,
        },
        "markdown": {
            "text": txt, "heading": ink, "link": ink, "linkText": txt, "code": ink, "blockQuote": dim, "emphasis": ink,
            "strong": ink, "horizontalRule": dim, "listItem": txt, "listEnumeration": txt, "image": txt, "imageText": txt,
            "codeBlock": txt,
        },
        "@dialog": {"background": {"base": "#111111" if mode == "dark" else "#fafafa"}},
    }


def build(name):
    doc = {"$schema": "https://opencode.ai/theme.json", "base": {"categorical": ["ink", "txt", "dim", "mid"], **tokens("dark")}}
    if name == "obl":
        doc["dark"] = {"hue": hues("dark")}
    light = {"hue": hues("light"), **{k: v for k, v in tokens("light").items()}}
    doc["light"] = light
    if name == "obl-light":
        doc["base"] = {"categorical": doc["base"]["categorical"], **tokens("light")}
    return doc


def hex_to_rgb(h):
    h = h.lstrip("#")
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


# ---- contrast check -------------------------------------------------------------------------------------------

def merge(a, b):
    out = dict(a)
    for k, v in b.items():
        out[k] = merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def lookup(tree, path):
    cur = tree
    for part in path:
        cur = cur[part]
    return cur


def resolve(value, tree, depth=0):
    while isinstance(value, str) and value.startswith("$") and depth < 20:
        path = value[1:].split(".")
        value = lookup(tree, path)
        depth += 1
    return value


def lum(h):
    def f(c):
        c /= 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = hex_to_rgb(h)
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)


def ratio(a, b):
    la, lb = lum(a), lum(b)
    if la < lb:
        la, lb = lb, la
    return (la + 0.05) / (lb + 0.05)


def check(doc, label):
    failures = 0
    for mode in ("dark", "light"):
        if mode not in doc:
            continue
        tree = merge(doc["base"], doc[mode])
        # hue aliases resolve through the tree: $hue.accent -> {"$hue.teal"}
        hue = tree["hue"]
        for k in ("accent", "interactive", "neutral"):
            hue[k] = hue[hue[k].split(".")[-1]]
        R = lambda path: resolve(lookup(tree, path.split(".")), tree)
        bg, r1, r2 = PAGE[mode], R("background.raised.base"), R("background.raised.high")
        pairs = []  # (name, fg, bg, minimum)
        for surface, sv in (("base", bg), ("raised", r1), ("raised.high", r2)):
            pairs += [("text.base on " + surface, R("text.base"), sv, 7.0), ("text.muted on " + surface, R("text.muted"), sv, 4.5)]
        for k in ("error", "warning", "success", "info"):
            pairs.append(("feedback." + k + " on base", R("text.feedback.%s.base" % k), bg, 4.5))
        for k in ("added", "removed", "context", "hunkHeader"):
            pairs.append(("diff.text." + k + " on diff bg", R("diff.text." + k), R("diff.background." + ("context" if k == "hunkHeader" else k)), 4.5))
        for k in ("added", "removed"):
            pairs.append(("diff.lineNumber on " + k, R("diff.lineNumber.text"), R("diff.lineNumber.background." + k), 4.5))
        for k in tree["syntax"]:
            pairs.append(("syntax." + k, R("syntax." + k), bg, 4.5))
            pairs.append(("syntax." + k + " on diff.added", R("syntax." + k), R("diff.background.added"), 4.5))
            pairs.append(("syntax." + k + " on diff.removed", R("syntax." + k), R("diff.background.removed"), 4.5))
        for k in tree["markdown"]:
            pairs.append(("markdown." + k, R("markdown." + k), bg, 4.5 if k != "horizontalRule" else 3.0))
        pairs.append(("border on base (non-text)", R("border.base"), bg, 1.5))
        pairs.append(("accent.400 on base", R("hue.accent.400"), bg, 4.5))
        pairs.append(("interactive.400 on base", R("hue.interactive.400"), bg, 4.5))
        for k in range(len(doc["base"]["categorical"])):
            name = doc["base"]["categorical"][k]
            pairs.append(("categorical[%d]=%s.400 on base" % (k, name), R("hue.%s.400" % name), bg, 4.5))
        worst = None
        for name, fg, bgc, minimum in pairs:
            if bgc == "transparent":
                bgc = PAGE[mode]
            r = ratio(fg, bgc)
            ok = r >= minimum
            if not ok:
                failures += 1
                print("  FAIL %s %-5s %-44s %.2f < %.1f (%s on %s)" % (label, mode, name, r, minimum, fg, bgc))
            worst = r if worst is None else min(worst, r)
        print("%s %-5s %d pairs, lowest ratio %.2f" % (label, mode, len(pairs), worst))
    return failures


def main():
    names = ["obl", "obl-light"]
    if "--check" not in sys.argv:
        for name in names:
            with open(os.path.join(HERE, name + ".json"), "w") as f:
                json.dump(build(name), f, indent=2)
                f.write("\n")
            print("wrote theme/%s.json" % name)
    failures = 0
    for name in names:
        with open(os.path.join(HERE, name + ".json")) as f:
            failures += check(json.load(f), name)
    print("contrast failures:", failures)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
