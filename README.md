# AI Image Inspector (Mobile Upload Edition)

Phone-friendly GitHub upload: all app code is in app.py. Upload app.py, requirements.txt, render.yaml to the repository root. Then connect the repository to Render as a Blueprint or create a Python Web Service. Build: `pip install -r requirements.txt`; Start: `gunicorn -w 2 -b 0.0.0.0:$PORT app:app`.

Limitations: no pixel-level AI classifier; SynthID is not decoded; C2PA check is unavailable unless c2patool is installed on the server. Cleaning re-encodes the exported copy and may remove embedded C2PA credentials and standard metadata; it does not remove SynthID.
