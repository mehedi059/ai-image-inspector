import os, io, json, hashlib, subprocess, shutil
from datetime import datetime, timezone
from flask import Flask, render_template_string, request, jsonify, send_file
from PIL import Image, ExifTags, UnidentifiedImageError
from werkzeug.utils import secure_filename

APP_NAME = "AI Image Inspector"
MAX_MB = int(os.getenv("MAX_UPLOAD_MB", "15"))
ALLOWED = {"jpg", "jpeg", "png", "webp", "tif", "tiff", "bmp"}
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_MB * 1024 * 1024
app.secret_key = os.getenv("SECRET_KEY", "change-this-secret-before-deployment")

def sha256(data):
    return hashlib.sha256(data).hexdigest()

def exif_dict(img):
    out = {}
    try:
        raw = img.getexif()
        for k, v in raw.items():
            name = ExifTags.TAGS.get(k, str(k))
            if isinstance(v, bytes):
                v = f"[binary data: {len(v)} bytes]"
            elif isinstance(v, (tuple, list)):
                v = ", ".join(map(str, v[:12]))
            out[name] = str(v)[:500]
    except Exception:
        pass
    return out

def c2pa_check(data, image_format):
    """Best-effort C2PA presence/manifest check. No cryptographic trust claim without validator output."""
    exe = shutil.which("c2patool")
    if not exe:
        return {
            "status": "not_checked",
            "summary": "c2patool is not installed on this server.",
            "details": "C2PA Content Credentials check requires the optional c2patool binary."
        }
    import tempfile
    suffix = {"JPEG":".jpg", "PNG":".png", "WEBP":".webp", "TIFF":".tiff", "BMP":".bmp"}.get(image_format, ".bin")
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=True) as f:
        f.write(data); f.flush()
        try:
            p = subprocess.run([exe, f.name], capture_output=True, text=True, timeout=20)
            output = (p.stdout or "") + "\n" + (p.stderr or "")
            if p.returncode == 0 and output.strip():
                try:
                    parsed = json.loads(p.stdout)
                    has_manifest = bool(parsed) and ("manifests" in parsed or "active_manifest" in parsed or "claim_generator" in parsed)
                except Exception:
                    has_manifest = "manifest" in output.lower() or "c2pa" in output.lower()
                if has_manifest:
                    return {"status":"found", "summary":"C2PA manifest information was returned by c2patool.", "details": output[:5000]}
            if "no manifest" in output.lower() or "not found" in output.lower():
                return {"status":"not_found", "summary":"No C2PA manifest was reported by c2patool.", "details":output[:2000]}
            return {"status":"inconclusive", "summary":"c2patool could not confirm a C2PA manifest.", "details":output[:2000]}
        except subprocess.TimeoutExpired:
            return {"status":"inconclusive", "summary":"C2PA check timed out.", "details":"The validator exceeded its time limit."}
        except Exception as e:
            return {"status":"inconclusive", "summary":"C2PA check failed.", "details":str(e)[:500]}

def inspect_image(data, filename):
    try:
        img = Image.open(io.BytesIO(data))
        img.verify()
        img = Image.open(io.BytesIO(data))
    except (UnidentifiedImageError, OSError) as e:
        raise ValueError("Unsupported or damaged image file.") from e

    fmt = (img.format or "").upper()
    if fmt not in {"JPEG", "PNG", "WEBP", "TIFF", "BMP"}:
        raise ValueError("This image format is not supported.")
    exif = exif_dict(img)
    info = {str(k): str(v)[:500] for k,v in img.info.items()
            if not isinstance(v, bytes)}
    raw_lower = data.lower()
    metadata_text = " ".join([str(k)+" "+str(v) for k,v in exif.items()] +
                             [str(k)+" "+str(v) for k,v in info.items()]).lower()
    ai_terms = ["midjourney", "stable diffusion", "comfyui", "automatic1111",
                "dall-e", "openai", "adobe firefly", "generative ai",
                "trainedalgorithmicmedia", "algorithmicmedia", "made with google ai"]
    signals = sorted({term for term in ai_terms if term in metadata_text or term.encode() in raw_lower})
    gps = any(k.startswith("GPS") for k in exif)
    c2pa = c2pa_check(data, fmt)
    return {
        "filename": secure_filename(filename) or "image",
        "format": fmt, "width": img.width, "height": img.height,
        "mode": img.mode, "bytes": len(data), "sha256": sha256(data),
        "exif": exif, "file_metadata": info,
        "ai_metadata_signals": signals,
        "gps_found": gps,
        "c2pa": c2pa,
        "synthid": {
            "status":"not_available_in_this_app",
            "summary":"This app does not directly decode SynthID.",
            "details":"Use Google's official SynthID Detector for a watermark check. No negative SynthID result is inferred here."
        },
        "ai_detection": {
            "status":"metadata_only",
            "summary":"Metadata indicators only; no visual AI classifier is connected.",
            "details":"Metadata can be removed or forged. No AI-origin conclusion can be made from missing metadata."
        },
        "checked_at": datetime.now(timezone.utc).isoformat()
    }

@app.route("/")
def home():
    return render_template_string(PAGE, max_mb=MAX_MB, css=CSS, js=JS)

@app.route("/api/analyze", methods=["POST"])
def analyze():
    f = request.files.get("image")
    if not f or not f.filename:
        return jsonify(error="Choose an image first."), 400
    ext = f.filename.rsplit(".",1)[-1].lower() if "." in f.filename else ""
    if ext not in ALLOWED:
        return jsonify(error="Unsupported file extension."), 400
    data = f.read()
    try:
        result = inspect_image(data, f.filename)
    except ValueError as e:
        return jsonify(error=str(e)), 400
    return jsonify(result)

@app.route("/api/clean", methods=["POST"])
def clean():
    f = request.files.get("image")
    consent = request.form.get("confirm_remove") == "yes"
    if not consent:
        return jsonify(error="Confirm that you understand provenance data will be removed from the exported copy."), 400
    if not f or not f.filename:
        return jsonify(error="Choose an image first."), 400
    data = f.read()
    try:
        img = Image.open(io.BytesIO(data))
        img.load()
    except Exception:
        return jsonify(error="Unsupported or damaged image."), 400
    fmt = (img.format or "").upper()
    if fmt not in {"JPEG", "PNG", "WEBP", "TIFF", "BMP"}:
        return jsonify(error="Unsupported image format."), 400

    # Re-encoding creates a new derivative and intentionally drops metadata and embedded C2PA credentials.
    if img.mode not in ("RGB", "RGBA"):
        img = img.convert("RGBA" if "transparency" in img.info else "RGB")
    out = io.BytesIO()
    out_fmt = "PNG" if fmt == "PNG" else ("WEBP" if fmt == "WEBP" else "JPEG")
    if out_fmt == "JPEG" and img.mode == "RGBA":
        bg = Image.new("RGB", img.size, (255,255,255)); bg.paste(img, mask=img.getchannel("A")); img = bg
    save_args = {"format":out_fmt}
    if out_fmt == "JPEG": save_args.update(quality=95, optimize=True)
    if out_fmt == "WEBP": save_args.update(quality=95, method=6)
    img.save(out, **save_args)
    out.seek(0)
    base = secure_filename(f.filename.rsplit(".",1)[0]) or "image"
    return send_file(out, mimetype={"JPEG":"image/jpeg","PNG":"image/png","WEBP":"image/webp"}[out_fmt],
                     as_attachment=True, download_name=f"{base}_metadata_clean.{out_fmt.lower()}")

@app.errorhandler(413)
def too_large(_):
    return jsonify(error=f"File too large. Maximum size is {MAX_MB} MB."), 413



PAGE = '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">\n<title>AI Image Inspector</title><style>{{ css|safe }}</style>\n</head>\n<body>\n<header class="top"><div class="brand"><span class="logo">AI</span><div><b>AI Image Inspector</b><small>Image provenance & metadata toolkit</small></div></div><span class="pill">Privacy-first</span></header>\n<main>\n<section class="hero"><div class="eyebrow">IMAGE FORENSICS TOOLKIT</div><h1>Understand what\'s <span>inside your image.</span></h1><p>Inspect metadata, look for AI-related provenance clues, check C2PA credentials and export a cleaned copy.</p></section>\n<section class="workspace">\n<div class="upload panel" id="drop">\n<div class="upload-icon">↥</div><h2>Upload an image</h2><p>Drag and drop or choose a file from your device</p>\n<input type="file" id="file" accept=".jpg,.jpeg,.png,.webp,.tif,.tiff,.bmp,image/*" hidden>\n<button class="primary" id="choose">Choose image</button><small>JPG, PNG, WEBP, TIFF, BMP · Maximum {{max_mb}} MB</small>\n<div id="filename" class="filename">No image selected</div>\n</div>\n<div class="panel privacy"><div class="privacy-icon">🔒</div><div><b>Privacy notice</b><p>Images are processed by this server only for the request. This demo does not save uploads intentionally. Deploy with HTTPS, access controls and a privacy policy before public use.</p></div></div>\n<div class="actions"><button class="primary" id="analyze" disabled>Analyze image <span>→</span></button><button class="secondary" id="clean" disabled>Remove metadata & credentials</button></div>\n<div id="error" class="error" hidden></div>\n<section id="results" hidden>\n<div class="results-head"><div><div class="eyebrow">ANALYSIS REPORT</div><h2>Inspection results</h2></div><button id="json" class="secondary small">Download JSON report</button></div>\n<div id="summary" class="summary-grid"></div>\n<div class="panel"><h3>Image details</h3><div id="details" class="detail-grid"></div></div>\n<div class="panel"><h3>AI & provenance checks</h3><div id="checks"></div></div>\n<div class="panel"><h3>Metadata found</h3><div id="metadata"></div></div>\n<div class="notice"><b>Important:</b> “Not detected” does not prove an image is authentic. Metadata can be stripped, edited or forged. This app does not currently perform pixel-level AI classification or decode SynthID.</div>\n</section>\n</section>\n</main>\n<footer>AI Image Inspector · Local project starter · Verify before trusting</footer>\n<div id="modal" class="modal" hidden><div class="modal-card"><h2>Remove provenance information?</h2><p>This creates a new re-encoded image. EXIF/XMP and embedded C2PA Content Credentials in the exported copy may be removed. This cannot remove an invisible SynthID watermark from image pixels. The original file is not overwritten.</p><label class="confirm"><input type="checkbox" id="confirm"> I understand that provenance and authenticity information may be permanently lost from the exported copy.</label><div class="modal-actions"><button class="secondary" id="cancel">Cancel</button><button class="danger" id="confirmClean" disabled>Clean & download</button></div></div></div>\n<script>{{ js|safe }}</script>\n</body></html>\n'
CSS = ':root{--bg:#0b1020;--panel:#121a2d;--line:#25314b;--text:#eef3ff;--muted:#9eabc4;--blue:#7c9cff;--cyan:#68e0d0;--red:#ff777e}\n*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 50% -20%,#1d2a4b 0,transparent 55%),var(--bg);color:var(--text);font:15px/1.55 Inter,system-ui,-apple-system,Segoe UI,sans-serif}.top{height:76px;border-bottom:1px solid #202b42;display:flex;align-items:center;justify-content:space-between;padding:0 max(22px,calc((100% - 1080px)/2))}.brand{display:flex;gap:12px;align-items:center}.brand b{display:block;font-size:15px}.brand small{color:var(--muted);font-size:12px}.logo{display:grid;place-items:center;width:40px;height:40px;border-radius:13px;background:linear-gradient(135deg,#7897ff,#5de0d1);color:#07101d;font-weight:900}.pill{border:1px solid #315b58;color:#80e4d6;border-radius:30px;padding:5px 12px;font-size:12px}main{max-width:900px;margin:0 auto;padding:54px 20px 80px}.hero{text-align:center;margin-bottom:34px}.eyebrow{font-size:11px;letter-spacing:2px;color:var(--cyan);font-weight:800}.hero h1{font-size:clamp(34px,6vw,54px);line-height:1.08;letter-spacing:-2px;margin:14px 0}.hero h1 span{color:var(--blue)}.hero p{max-width:620px;margin:0 auto;color:var(--muted);font-size:16px}.workspace{display:grid;gap:16px}.panel{background:linear-gradient(145deg,#151f35,#11192b);border:1px solid var(--line);border-radius:18px;padding:23px}.upload{text-align:center;padding:38px 20px;border-style:dashed}.upload.drag{border-color:var(--cyan);background:#15263a}.upload-icon{margin:auto auto 12px;width:52px;height:52px;display:grid;place-items:center;border-radius:16px;background:#202e4b;color:var(--cyan);font-size:30px}.upload h2{margin:0;font-size:21px}.upload p,.upload small{color:var(--muted)}.upload small{display:block;margin-top:13px}.filename{color:var(--cyan);font-size:13px;margin-top:13px;overflow-wrap:anywhere}.button,button{border:0;border-radius:11px;padding:12px 17px;font-weight:750;font-size:14px;cursor:pointer;transition:.15s}button:disabled{opacity:.4;cursor:not-allowed}.primary{background:linear-gradient(110deg,#8ba4ff,#67dfd0);color:#07101b}.secondary{background:#202c43;border:1px solid #35425d;color:var(--text)}.danger{background:#a83d50;color:white}.privacy{display:flex;gap:14px;align-items:flex-start;padding:16px 19px}.privacy-icon{font-size:22px}.privacy p{margin:3px 0 0;color:var(--muted);font-size:13px}.actions{display:flex;gap:12px;flex-wrap:wrap}.actions button{flex:1;min-width:210px}.error{border:1px solid #803c4a;background:#351c29;color:#ffb4bb;padding:13px;border-radius:12px}.results-head{display:flex;align-items:center;justify-content:space-between;margin:16px 0 2px;gap:12px}.results-head h2{margin:3px 0;font-size:25px}.small{padding:9px 12px;font-size:12px}.summary-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}.stat{background:#141e33;border:1px solid var(--line);border-radius:14px;padding:16px}.stat small{display:block;color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:1px}.stat b{display:block;font-size:16px;margin-top:5px;overflow-wrap:anywhere}.panel h3{margin:0 0 16px;font-size:17px}.detail-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:12px}.detail{border-bottom:1px solid #26324a;padding:7px 0}.detail small{display:block;color:var(--muted)}.detail b{overflow-wrap:anywhere}.check{padding:13px 0;border-bottom:1px solid #26324a}.check:last-child{border:0}.check-head{display:flex;justify-content:space-between;gap:12px}.status{font-size:11px;font-weight:800;padding:3px 8px;border-radius:20px;background:#27334b;color:#bdc9df;white-space:nowrap}.status.found{background:#4a2a32;color:#ffb4bc}.status.not_found{background:#173c35;color:#8ce5c5}.check p{color:var(--muted);font-size:13px;margin:5px 0}.metadata-list{display:grid;grid-template-columns:1fr 2fr;gap:8px 14px;font-size:13px}.metadata-list div:nth-child(odd){color:var(--muted)}.notice{border:1px solid #65532b;background:#302918;color:#e9d6a5;border-radius:13px;padding:14px;font-size:13px}.modal{position:fixed;inset:0;background:#050914d9;display:grid;place-items:center;padding:18px;z-index:5}.modal[hidden]{display:none!important}.modal-card{max-width:520px;background:#172139;border:1px solid #3b4966;border-radius:18px;padding:24px;box-shadow:0 20px 80px #0008}.modal-card h2{margin:0 0 8px}.modal-card p{color:var(--muted);font-size:14px}.confirm{display:flex;gap:10px;align-items:flex-start;font-size:13px;margin:18px 0}.confirm input{margin-top:4px}.modal-actions{display:flex;justify-content:flex-end;gap:10px}footer{text-align:center;color:#73809a;font-size:12px;padding:25px;border-top:1px solid #202b42}@media(max-width:600px){main{padding:35px 14px 55px}.top{padding:0 15px}.summary-grid{grid-template-columns:1fr 1fr}.summary-grid .stat:last-child{grid-column:span 2}.detail-grid{grid-template-columns:1fr}.results-head{align-items:flex-start;flex-direction:column}.metadata-list{grid-template-columns:1fr;gap:3px}.metadata-list div:nth-child(even){margin-bottom:8px}.actions{flex-direction:column}.actions button{width:100%}}\n'
JS = 'const $=id=>document.getElementById(id);let selected=null,lastReport=null;\n$("choose").onclick=()=>$("file").click();\n$("file").onchange=e=>setFile(e.target.files[0]);\nfunction setFile(f){if(!f)return;selected=f;$("filename").textContent=f.name+" · "+(f.size/1024/1024).toFixed(2)+" MB";$("analyze").disabled=false;$("clean").disabled=false;$("error").hidden=true;$("results").hidden=true}\nconst drop=$("drop");["dragenter","dragover"].forEach(n=>drop.addEventListener(n,e=>{e.preventDefault();drop.classList.add("drag")}));["dragleave","drop"].forEach(n=>drop.addEventListener(n,e=>{e.preventDefault();drop.classList.remove("drag")}));drop.addEventListener("drop",e=>setFile(e.dataTransfer.files[0]));\nfunction err(msg){$("error").textContent=msg;$("error").hidden=false}\nfunction statusLabel(s){return ({found:"FOUND",not_found:"NOT FOUND",inconclusive:"INCONCLUSIVE",not_checked:"NOT CHECKED",not_available_in_this_app:"NOT AVAILABLE",metadata_only:"METADATA ONLY"})[s]||s.toUpperCase()}\nfunction stat(label,value){return `<div class="stat"><small>${label}</small><b>${value}</b></div>`}\nfunction safe(s){return String(s??"").replace(/[&<>"\']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",\'"\':"&quot;","\'":"&#39;"}[c]))}\n$("analyze").onclick=async()=>{if(!selected)return;busy(true);let fd=new FormData();fd.append("image",selected);try{let r=await fetch("/api/analyze",{method:"POST",body:fd}),d=await r.json();if(!r.ok)throw Error(d.error||"Analysis failed");lastReport=d;render(d)}catch(e){err(e.message)}finally{busy(false)}};\nfunction busy(v){$("analyze").disabled=v||!selected;$("clean").disabled=v||!selected;$("analyze").textContent=v?"Analyzing…":"Analyze image →"}\nfunction render(d){$("results").hidden=false;$("summary").innerHTML=stat("File type",d.format)+stat("Dimensions",`${d.width} × ${d.height}`)+stat("AI metadata clues",d.ai_metadata_signals.length?d.ai_metadata_signals.length:"None found");let pairs=[["Filename",d.filename],["File size",(d.bytes/1024).toFixed(1)+" KB"],["Color mode",d.mode],["SHA-256",d.sha256],["GPS metadata",d.gps_found?"Present":"Not found"],["Checked at",new Date(d.checked_at).toLocaleString()]];$("details").innerHTML=pairs.map(([a,b])=>`<div class="detail"><small>${safe(a)}</small><b>${safe(b)}</b></div>`).join("");\nlet checks=[["C2PA Content Credentials",d.c2pa],["SynthID watermark",d.synthid],["AI-origin assessment",d.ai_detection]];$("checks").innerHTML=checks.map(([name,c])=>`<div class="check"><div class="check-head"><b>${safe(name)}</b><span class="status ${safe(c.status)}">${statusLabel(c.status)}</span></div><p>${safe(c.summary)}</p><p>${safe(c.details)}</p></div>`).join("");\nlet meta={...d.exif,...d.file_metadata};let keys=Object.keys(meta);$("metadata").innerHTML=keys.length?`<div class="metadata-list">${keys.map(k=>`<div>${safe(k)}</div><div>${safe(meta[k])}</div>`).join("")}</div>`:"No readable EXIF or common file metadata fields found.";if(d.ai_metadata_signals.length)$("metadata").innerHTML+=`<p><b>AI-related strings:</b> ${d.ai_metadata_signals.map(safe).join(", ")}</p>`}\n$("json").onclick=()=>{if(!lastReport)return;let blob=new Blob([JSON.stringify(lastReport,null,2)],{type:"application/json"}),a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download="ai-image-inspector-report.json";a.click();URL.revokeObjectURL(a.href)};\n$("clean").onclick=()=>{$("confirm").checked=false;$("confirmClean").disabled=true;$("modal").hidden=false};$("cancel").onclick=()=>{$("modal").hidden=true};$("confirm").onchange=e=>$("confirmClean").disabled=!e.target.checked;\n$("confirmClean").onclick=async()=>{if(!selected)return;let fd=new FormData();fd.append("image",selected);fd.append("confirm_remove","yes");$("confirmClean").disabled=true;$("confirmClean").textContent="Processing…";try{let r=await fetch("/api/clean",{method:"POST",body:fd});if(!r.ok){let d=await r.json();throw Error(d.error||"Could not clean image")}let blob=await r.blob(),url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download=r.headers.get("Content-Disposition")?.split("filename=")[1]?.replaceAll(\'"\',"")||"clean-image";a.click();URL.revokeObjectURL(url);$("modal").hidden=true}catch(e){err(e.message)}finally{$("confirmClean").textContent="Clean & download";$("confirmClean").disabled=!$("confirm").checked}};\n'

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT","5000")), debug=False)
