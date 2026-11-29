"""gerar_pdf.py - converte relatorio.md em relatorio.html e relatorio.pdf (via Microsoft Edge headless).
   Requer: pip install markdown ; Edge instalado ; internet (Mermaid via CDN).
   python relatorio/gerar_pdf.py"""
import html
import pathlib
import re
import subprocess

import markdown

AQUI = pathlib.Path(__file__).resolve().parent
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"

texto = (AQUI / "relatorio.md").read_text(encoding="utf-8")

# blocos ```mermaid viram <div class="mermaid"> (renderizados no navegador)
blocos = []
def guarda(m):
    blocos.append(m.group(1))
    return f"\n\nMERMAID{len(blocos) - 1}\n\n"
texto = re.sub(r"```mermaid\n(.*?)```", guarda, texto, flags=re.S)

corpo = markdown.markdown(texto, extensions=["tables", "fenced_code", "md_in_html", "sane_lists"])
for i, b in enumerate(blocos):
    corpo = corpo.replace(f"<p>MERMAID{i}</p>", f'<div class="mermaid">{html.escape(b)}</div>')

CSS = """
@page { size: A4; margin: 2cm 1.8cm; }
body { font-family: 'Segoe UI', Calibri, Arial, sans-serif; font-size: 10.5pt; line-height: 1.45; color: #1a1a1a; }
h1 { color: #0b2f6b; font-size: 22pt; } h2 { color: #0b2f6b; border-bottom: 2px solid #0b5394; padding-bottom: 3px;
  margin-top: 1.6em; page-break-after: avoid; } h3 { color: #0b5394; page-break-after: avoid; }
table { border-collapse: collapse; width: 100%; margin: .6em 0; font-size: 9pt; page-break-inside: auto; }
th { background: #0b4a80; color: #fff; text-align: left; } th, td { border: 1px solid #b8c4d4; padding: 4px 6px; vertical-align: top; }
tr { page-break-inside: avoid; } tr:nth-child(even) td { background: #f3f6fa; }
code { font-family: Consolas, monospace; font-size: 8.8pt; background: #f1f3f5; padding: 0 2px; word-break: break-all; }
pre { background: #f6f8fa; border: 1px solid #dde3ea; padding: 8px; white-space: pre-wrap; word-break: break-all; font-size: 8.3pt; }
pre code { background: none; }
blockquote { border-left: 4px solid #e0a800; background: #fff8e1; margin: .8em 0; padding: .4em .8em; }
.capa { text-align: center; page-break-after: always; padding-top: 3cm; }
.capa h1 { font-size: 24pt; margin-top: 2cm; }
.mermaid { text-align: center; margin: 1em 0; page-break-inside: avoid; }
em { color: #444; }
img { max-width: 100%; border: 1px solid #ccc; display: block; margin: .5em auto; page-break-inside: avoid; }
"""

pagina = f"""<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<title>Trabalho 3 - Federação de Credenciais com Keycloak</title><style>{CSS}</style>
<script src="https://cdn.jsdelivr.net/npm/mermaid@10.9.1/dist/mermaid.min.js"></script>
<script>mermaid.initialize({{startOnLoad: true, theme: 'neutral', securityLevel: 'strict',
  flowchart: {{htmlLabels: true}}, sequence: {{useMaxWidth: true}}}});</script>
</head><body>{corpo}</body></html>"""

saida_html = AQUI / "relatorio.html"
saida_html.write_text(pagina, encoding="utf-8")
subprocess.run([EDGE, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                "--virtual-time-budget=15000", f"--print-to-pdf={AQUI / 'relatorio.pdf'}",
                saida_html.as_uri()], check=True)
print("gerado:", AQUI / "relatorio.pdf")
