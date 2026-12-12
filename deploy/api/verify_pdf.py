"""Renders a real PDF with the libraries of the API image: matplotlib chart + HTML + WeasyPrint, like aspm/report_render.py does.
Run inside the image by `aspm-web verify-pdf` (python - < this file). Prints versions, never any configuration.
  --freeze   also print every installed distribution that is not in backend/requirements.lock.txt (candidates for requirements-pdf.txt)
Exit codes: 0 ok, 2 WeasyPrint or a library it needs is not usable, 3 the PDF is not a PDF."""
import base64
import io
import sys
from importlib import metadata

try:
    from weasyprint import HTML
except Exception as exc:                                  # ImportError, or OSError when pango is missing
    print(f"verify-pdf: WeasyPrint is not usable: {type(exc).__name__}: {exc}", file=sys.stderr)
    sys.exit(2)

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

fig, ax = plt.subplots(figsize=(4, 2))
ax.bar(["critical", "high", "medium"], [1, 3, 5])
buf = io.BytesIO()
fig.savefig(buf, format="png")
png = base64.b64encode(buf.getvalue()).decode()

html = f"""<html><head><style>@page {{ size: A4; margin: 2cm }} body {{ font-family: sans-serif }}</style></head>
<body><h1>ASPM PDF check</h1><p>Chart and table, rendered by WeasyPrint.</p>
<img src="data:image/png;base64,{png}"/><table border="1"><tr><th>severity</th><th>count</th></tr><tr><td>high</td><td>3</td></tr></table></body></html>"""
pdf = HTML(string=html).write_pdf()
if not pdf.startswith(b"%PDF-") or len(pdf) < 2000:
    print("verify-pdf: the output is not a usable PDF", file=sys.stderr)
    sys.exit(3)

def ver(name):
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return "not installed"

print(f"verify-pdf: ok, {len(pdf)} bytes. weasyprint {ver('weasyprint')}, pydyf {ver('pydyf')}, pillow {ver('pillow')}, matplotlib {ver('matplotlib')}")
if "--freeze" in sys.argv[1:]:
    locked = set()
    try:
        for line in open("/opt/aspm-pins/requirements.lock.txt"):
            line = line.strip()
            if line and not line.startswith("#") and "==" in line:
                locked.add(line.split("==")[0].lower().replace("_", "-"))
    except OSError:
        pass
    for d in sorted(metadata.distributions(), key=lambda x: x.metadata["Name"].lower()):
        n = d.metadata["Name"].lower().replace("_", "-")
        if n not in locked and n not in ("aspm", "aspm-api", "pip", "setuptools", "wheel"):
            print(f"{d.metadata['Name']}=={d.version}")
