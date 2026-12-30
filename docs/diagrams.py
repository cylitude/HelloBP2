"""
Draws the README's diagrams: docs/images/{architecture,migration-flow,safety}-{light,dark}.svg.

    python3 docs/diagrams.py

Stdlib only. Edit the text here and re-run; the README shows the light or the
dark file to match the reader's GitHub theme. Documentation tooling, not part
of the skill or the zip.
"""
import os, html
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "images")
FONT = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif"
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
THEMES = {
 "light": dict(bg="#ffffff", panel="#f6f8fa", card="#ffffff", border="#d0d7de", text="#1f2328", muted="#59636e",
   agent="#8250df", know="#bc4c00", engine="#0969da", guard="#1a7f37", state="#6e7781", cf="#d9480f", bp="#1664ff", op="#bf3989",
   agent_bg="#fbefff", know_bg="#fff1e5", engine_bg="#ddf4ff", guard_bg="#dafbe1", state_bg="#f6f8fa", op_bg="#ffeff7", cf_bg="#fff4ec", bp_bg="#eaf1ff", red="#cf222e", red_bg="#ffebe9"),
 "dark": dict(bg="#0d1117", panel="#161b22", card="#0d1117", border="#30363d", text="#e6edf3", muted="#9198a1",
   agent="#a371f7", know="#f0883e", engine="#4493f8", guard="#3fb950", state="#9198a1", cf="#ff8c42", bp="#5c9bff", op="#f778ba",
   agent_bg="#21163a", know_bg="#2d1d0e", engine_bg="#0c2340", guard_bg="#0f2a17", state_bg="#161b22", op_bg="#2e1524", cf_bg="#2b1a0c", bp_bg="#0f1f3d", red="#f85149", red_bg="#2d1214"),
}
E = html.escape

class S:
    def __init__(s, w, h, t): s.w, s.h, s.t, s.o = w, h, t, []
    def rect(s, x, y, w, h, fill, stroke=None, r=10, sw=1.2, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        st = f' stroke="{stroke}" stroke-width="{sw}"' if stroke else ""
        s.o.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}"{st}{d}/>')
    def text(s, x, y, txt, size=13, color=None, weight=400, anchor="start", mono=False, italic=False):
        color = color or s.t["text"]
        fam = MONO if mono else FONT
        it = ' font-style="italic"' if italic else ""
        s.o.append(f'<text x="{x}" y="{y}" font-family="{fam}" font-size="{size}" font-weight="{weight}" fill="{color}" text-anchor="{anchor}"{it}>{E(txt)}</text>')
    def lines(s, x, y, rows, size=12.5, color=None, gap=None, anchor="start", weight=400, mono=False):
        gap = gap or size * 1.38
        for i, r in enumerate(rows):
            s.text(x, y + i * gap, r, size, color, weight, anchor, mono)
    def arrow(s, x1, y1, x2, y2, color=None, sw=1.6, dash=None, head=True):
        color = color or s.t["muted"]
        d = f' stroke-dasharray="{dash}"' if dash else ""
        mid = f' marker-end="url(#ah-{color[1:]})"' if head else ""
        s.markers = getattr(s, "markers", set()); s.markers.add(color)
        s.o.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{sw}"{d}{mid}/>')
    def path(s, d, color=None, sw=1.6, dash=None, head=True):
        color = color or s.t["muted"]
        da = f' stroke-dasharray="{dash}"' if dash else ""
        mid = f' marker-end="url(#ah-{color[1:]})"' if head else ""
        s.markers = getattr(s, "markers", set()); s.markers.add(color)
        s.o.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{sw}"{da}{mid}/>')
    def pill(s, x, y, txt, fg, bg, size=11):
        w = len(txt) * size * 0.6 + 16
        s.rect(x, y, w, size + 9, bg, fg, r=(size + 9) / 2, sw=1)
        s.text(x + w / 2, y + size + 2.5, txt, size, fg, 600, "middle")
        return w
    def save(s, name):
        ms = "".join(f'<marker id="ah-{c[1:]}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>' for c in sorted(getattr(s, "markers", set())))
        body = "\n".join(s.o)
        svg = f'<svg xmlns="http://www.w3.org/2000/svg" width="{s.w}" height="{s.h}" viewBox="0 0 {s.w} {s.h}"><defs>{ms}</defs><rect width="100%" height="100%" rx="14" fill="{s.t["bg"]}"/>\n{body}\n</svg>\n'
        open(os.path.join(OUT, name), "w").write(svg)

def card(s, x, y, w, h, title, rows, fg, bg, tsize=14, rsize=12.5):
    s.rect(x, y, w, h, bg, fg, r=10, sw=1.4)
    s.text(x + 14, y + 25, title, tsize, fg, 650)
    s.lines(x + 14, y + 46, rows, rsize, s.t["text"])

def group(s, x, y, w, h, label, fg, sub=None):
    s.rect(x, y, w, h, s.t["panel"], s.t["border"], r=12, sw=1.2)
    s.text(x + 16, y + 26, label, 13, fg, 700)
    if sub: s.text(x + 16 + len(label) * 8.8 + 10, y + 26, sub, 12, s.t["muted"])

# ---------------------------------------------------------------- architecture
def architecture(mode):
    t = THEMES[mode]; s = S(1200, 860, t)
    s.text(40, 46, "HelloBP architecture", 22, t["text"], 700)
    s.text(40, 70, "One engine on the operator's machine, three ways for an agent to drive it", 13.5, t["muted"])
    # operator
    s.rect(390, 92, 420, 58, t["op_bg"], t["op"], r=29, sw=1.5)
    s.text(600, 116, "Operator — partner engineer or customer team", 14, t["op"], 650, "middle")
    s.text(600, 136, "types secrets once in bpctl setup · approves each migration once", 12, t["muted"], 400, "middle")
    s.arrow(600, 150, 600, 182, t["op"])
    # agents
    group(s, 40, 186, 1120, 132, "AGENT", t["agent"], "pick one route — same results")
    cw, gap = 350, 15
    rows = [("Claude Code", ["plugin · /hellobp2 slash commands", "approval hook on every live change"]),
            ("Codex · Cursor · Gemini CLI", ["reads AGENTS.md", "runs bpctl in a shell"]),
            ("Doubao Work · Claude Desktop", ["MCP connector, 21 tools", "skills served via hellobp_reference"])]
    for i, (ti, rs) in enumerate(rows):
        card(s, 56 + i * (cw + gap), 222, cw, 82, ti, rs, t["agent"], t["agent_bg"])
    # hellobp panel
    s.arrow(330, 318, 330, 368, t["agent"]); s.text(340, 348, "reads the playbooks", 12, t["muted"])
    s.arrow(760, 318, 760, 368, t["agent"]); s.text(770, 348, "runs commands / calls tools", 12, t["muted"])
    s.rect(40, 372, 1120, 360, "none", t["border"], r=14, sw=1.4, dash="6 5")
    s.text(56, 396, "HELLOBP — ON THE OPERATOR'S MACHINE", 12.5, t["muted"], 700)
    # knowledge
    group(s, 56, 410, 250, 306, "KNOWLEDGE", t["know"])
    card(s, 70, 448, 222, 116, "hellobp2", ["BytePlus CDN, WAF, DNS,", "GTM, Certificates", "gotchas from live tests", "267-action catalog"], t["know"], t["know_bg"])
    card(s, 70, 578, 222, 124, "hellobp2-migrate", ["Cloudflare → BytePlus", "mapping, feature by feature", "plan format · certificates", "WAF · teardown"], t["know"], t["know_bg"])
    # engine
    group(s, 320, 410, 580, 160, "ENGINE", t["engine"], "bpctl — one core for the CLI and the connector")
    steps = [("extract", ["~70 Cloudflare", "reads, in code"]), ("check", ["nothing dropped,", "nothing widened"]),
             ("run", ["preview · apply", "read back · resume"]), ("report", ["verify, then", "report.html / .md"])]
    bw_, gp = 126, 14
    for i, (ti, rs) in enumerate(steps):
        x = 334 + i * (bw_ + gp)
        card(s, x, 448, bw_, 104, ti, rs, t["engine"], t["engine_bg"], 13.5, 11.5)
        if i < 3: s.arrow(x + bw_ + 1, 500, x + bw_ + gp - 1, 500, t["engine"])
    # guard
    group(s, 320, 584, 580, 132, "GUARD", t["guard"], "under every call, whichever route")
    gd = [("signing", ["checked byte for byte", "against the official SDK"]), ("write policy", ["preview by default · locks", "deletes need opt-in"]),
          ("audit & redaction", ["every live write logged", "no secrets, no private keys"])]
    for i, (ti, rs) in enumerate(gd):
        card(s, 334 + i * 188, 620, 178, 82, ti, rs, t["guard"], t["guard_bg"], 13.5, 11.5)
    s.arrow(610, 570, 610, 584, t["engine"])
    # local state
    group(s, 914, 410, 230, 306, "LOCAL STATE", t["state"])
    card(s, 928, 448, 202, 116, "~/.hellobp", ["named accounts", "Cloudflare tokens in", "the macOS Keychain", "audit.jsonl"], t["state"], t["state_bg"])
    card(s, 928, 578, 202, 124, "migration/<zone>/", ["inventory · coverage", "plan · run state", "report.html / .md", "resumes from here"], t["state"], t["state_bg"])
    s.arrow(900, 500, 914, 500, t["state"]); s.arrow(914, 520, 900, 520, t["state"])
    # APIs
    s.arrow(470, 716, 470, 772, t["guard"]); s.text(480, 752, "bearer token, never on a command line", 12, t["muted"])
    s.arrow(750, 716, 750, 772, t["guard"]); s.text(760, 752, "signed, policy-checked", 12, t["muted"])
    card(s, 300, 776, 300, 64, "Cloudflare API", ["reads the zone · adds certificate TXT records"], t["cf"], t["cf_bg"], 14, 12)
    card(s, 620, 776, 300, 64, "BytePlus OpenAPI", ["CDN · WAF · Certificates · DNS · GTM"], t["bp"], t["bp_bg"], 14, 12)
    s.save(f"architecture-{mode}.svg")

# ---------------------------------------------------------------- migration flow
def flow(mode):
    t = THEMES[mode]; s = S(1200, 400, t)
    s.text(40, 46, "How a migration runs", 22, t["text"], 700)
    s.text(40, 70, "Mechanical steps are code, so every agent gets the same result. The agent only does the mapping.", 13.5, t["muted"])
    bw, g, ex, x0, y0 = 126, 12, 14, 40, 142
    X = [x0 + i * (bw + g) + (ex if i >= 5 else 0) + (ex if i >= 6 else 0) for i in range(8)]
    s.rect(X[0], 92, X[4] + bw - X[0], 30, t["panel"], t["border"], r=8); s.text((X[0] + X[4] + bw) / 2, 112, "PLAN — nothing on BytePlus changes", 12.5, t["muted"], 700, "middle")
    s.rect(X[6], 92, X[7] + bw - X[6], 30, t["panel"], t["border"], r=8); s.text((X[6] + X[7] + bw) / 2, 112, "RUN — after one approval", 12.5, t["muted"], 700, "middle")
    who = {"code": (t["engine"], t["engine_bg"], "bpctl"), "agent": (t["agent"], t["agent_bg"], "agent"), "op": (t["op"], t["op_bg"], "operator")}
    st = [("1", "Ready?", "code", ["keys, reads,", "feature switches"]),
          ("2", "Extract", "code", ["whole zone,", "~70 reads"]),
          ("3", "Map", "agent", ["each feature →", "plan + report"]),
          ("4", "Check", "code", ["nothing dropped", "or widened"]),
          ("5", "Preview", "code", ["every change", "and its timing"]),
          ("6", "Approve", "op", ["once, for the", "whole plan"]),
          ("7", "Apply", "code", ["retries, reads", "back, resumes"]),
          ("8", "Report", "code", ["what moved,", "what didn't, why"])]
    for i, (n, ti, k, rs) in enumerate(st):
        fg, bg, lab = who[k]; x = X[i]
        s.rect(x, y0, bw, 132, bg, fg, r=12, sw=1.5)
        s.o.append(f'<circle cx="{x+22}" cy="{y0+24}" r="12" fill="{fg}"/>')
        s.text(x + 22, y0 + 28.5, n, 12.5, t["bg"], 700, "middle")
        s.text(x + 42, y0 + 29, ti, 15, fg, 700)
        s.lines(x + 11, y0 + 62, rs, 11.5, t["text"])
        s.pill(x + 11, y0 + 102, lab, fg, t["card"], 10.5)
        if i < 7: s.arrow(x + bw + 1, y0 + 66, X[i + 1] - 2, y0 + 66, t["muted"])
    x3, x4 = X[2], X[3]
    # loop back check -> map
    s.path(f"M{x4+bw/2},{y0+132} C{x4+bw/2},{y0+175} {x3+bw/2},{y0+175} {x3+bw/2},{y0+134}", t["agent"], 1.5, "5 4")
    s.text((x3 + x4 + bw) / 2, y0 + 176, "fix and re-check until clean", 11.5, t["agent"], 600, "middle")
    # legend + note
    y = 352
    lx = 40
    for k in ("code", "agent", "op"):
        fg, bg, lab = who[k]
        s.o.append(f'<circle cx="{lx+6}" cy="{y-4}" r="6" fill="{fg}"/>')
        txt = {"code": "done by bpctl (code)", "agent": "done by the agent", "op": "done by the operator"}[k]
        s.text(lx + 18, y, txt, 12.5, t["muted"]); lx += len(txt) * 7 + 50
    s.text(1160, y, "DNS stays on Cloudflare · no traffic moves until the customer switches", 12.5, t["muted"], 400, "end")
    s.save(f"migration-flow-{mode}.svg")

# ---------------------------------------------------------------- safety
def safety(mode):
    t = THEMES[mode]; s = S(1200, 640, t)
    s.text(40, 46, "Safe by default", 22, t["text"], 700)
    s.text(40, 70, "Every change to BytePlus passes these gates in order. Fail one and nothing is sent.", 13.5, t["muted"])
    def gate(y, n, title, sub, h=62, x=40, w=1120, fg=None, bg=None):
        fg = fg or t["guard"]; bg = bg or t["guard_bg"]
        s.rect(x, y, w, h, bg, fg, r=12, sw=1.4)
        s.o.append(f'<circle cx="{x+30}" cy="{y+h/2}" r="14" fill="{fg}"/>')
        s.text(x + 30, y + h / 2 + 5, n, 13, t["bg"], 700, "middle")
        s.text(x + 58, y + h / 2 - 4, title, 15, fg, 700)
        s.text(x + 58, y + h / 2 + 16, sub, 12.2, t["text"])
    def refused(y, h, txt="refused"):
        s.arrow(1160, y + h / 2, 1178, y + h / 2, t["red"]) if False else None
    gate(92, "1", "Locked accounts stay locked", "An account or Cloudflare token marked read-only refuses every write, --live included. Only the operator unlocks it, in a terminal.")
    # route split
    s.text(600, 186, "then, depending on how the agent connects", 12.5, t["muted"], 600, "middle")
    s.arrow(320, 160, 320, 200, t["muted"]); s.arrow(880, 160, 880, 200, t["muted"])
    # CLI column
    cx, cw = 40, 550
    s.rect(cx, 204, cw, 236, t["panel"], t["border"], r=12)
    s.text(cx + 18, 230, "CLI — Claude Code, Codex, Cursor…", 13.5, t["agent"], 700)
    gate(246, "2", "CLI not locked to the connector", "bpctl setup --lock-cli hands this account to MCP only", 56, cx + 14, cw - 28)
    gate(312, "3", "--live, or it's only a preview", "Without --live every write is simulated", 56, cx + 14, cw - 28)
    gate(378, "4", "Operator approves the prompt", "Claude Code's hook asks before every --live", 56, cx + 14, cw - 28, t["op"], t["op_bg"])
    # MCP column
    mx = 610
    s.rect(mx, 204, cw, 236, t["panel"], t["border"], r=12)
    s.text(mx + 18, 230, "MCP connector — Doubao Work, Claude Desktop…", 13.5, t["agent"], 700)
    gate(246, "2", "Started with --allow-live", "Set by the operator; otherwise preview-only", 56, mx + 14, cw - 28)
    gate(312, "3", "Preview + one-time confirm token", "Token is tied to that exact request", 56, mx + 14, cw - 28)
    gate(378, "4", "Operator says yes in the chat", "For that request; silence is not a yes", 56, mx + 14, cw - 28, t["op"], t["op_bg"])
    s.arrow(320, 440, 320, 470, t["muted"]); s.arrow(880, 440, 880, 470, t["muted"])
    gate(474, "5", "Plans run exactly as previewed; deletes need opt-in", "A migration runs only the plan that was previewed. Deletes, stops and unbinds also need --allow-destructive.")
    s.arrow(600, 536, 600, 562, t["muted"])
    gate(566, "✓", "Sent, signed, and logged", "Every live write goes to ~/.hellobp/audit.jsonl. Secrets and certificate private keys never appear in output or chat.", 58, fg=t["engine"], bg=t["engine_bg"])
    s.save(f"safety-{mode}.svg")

for m in THEMES:
    architecture(m); flow(m); safety(m)
print("wrote", ", ".join(sorted(f for f in os.listdir(OUT) if f.endswith('.svg'))))
