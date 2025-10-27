from flask import Flask, jsonify, request, send_file, render_template, abort
import json, os, csv, io, datetime, yaml

APP_ROOT = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(APP_ROOT, "data")
REGISTER_PATH = os.path.join(DATA_DIR, "register.json")
TAXONOMIES_PATH = os.path.join(DATA_DIR, "taxonomies.json")
MITRE_ENTERPRISE_PATH = os.path.join(DATA_DIR, "mitre", "enterprise-attack.json")
CONFIG_PATH = os.path.join(APP_ROOT, "config.yaml")

app = Flask(__name__)

def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default

def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

def load_config():
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except Exception:
        return {}

@app.route("/")
def index():
    cfg = load_config()
    return render_template("index.html", config=cfg)

@app.route("/api/threats", methods=["GET"])
def list_threats():
    register = load_json(REGISTER_PATH, [])
    return jsonify(register)

@app.route("/api/threats", methods=["POST"])
def create_threat():
    register = load_json(REGISTER_PATH, [])
    rec = request.json or {}
    fwid = rec.get("Framework_ID", "").strip()
    if not fwid:
        return jsonify({"error": "Framework_ID is required"}), 400
    if any(r.get("Framework_ID")==fwid for r in register):
        return jsonify({"error": "Framework_ID already exists"}), 400
    register.append(rec)
    save_json(REGISTER_PATH, register)
    return jsonify(rec), 201

@app.route("/api/threats/<fwid>", methods=["GET"])
def read_threat(fwid):
    register = load_json(REGISTER_PATH, [])
    rec = next((r for r in register if r.get("Framework_ID")==fwid), None)
    if not rec: abort(404)
    return jsonify(rec)

@app.route("/api/threats/<fwid>", methods=["PUT"])
def update_threat(fwid):
    register = load_json(REGISTER_PATH, [])
    idx = next((i for i,r in enumerate(register) if r.get("Framework_ID")==fwid), None)
    if idx is None: abort(404)
    patch = request.json or {}
    register[idx] = patch
    save_json(REGISTER_PATH, register)
    return jsonify(register[idx])

@app.route("/api/threats/<fwid>", methods=["DELETE"])
def delete_threat(fwid):
    register = load_json(REGISTER_PATH, [])
    newreg = [r for r in register if r.get("Framework_ID")!=fwid]
    if len(newreg)==len(register): abort(404)
    save_json(REGISTER_PATH, newreg)
    return jsonify({"ok": True})

@app.route("/api/taxonomies", methods=["GET"])
def get_taxonomies():
    data = load_json(TAXONOMIES_PATH, {"threat_categories":[], "failure_types":[]})
    return jsonify(data)

def _load_mitre():
    data = load_json(MITRE_ENTERPRISE_PATH, {})
    objects = data.get("objects", [])
    techniques = []
    tactics = []
    for obj in objects:
        if obj.get("type") == "attack-pattern":
            external = obj.get("external_references", [])
            tid = None
            for ref in external:
                if ref.get("external_id","").startswith("T"):
                    tid = ref["external_id"]
                    break
            if not tid: continue
            techniques.append({
                "id": tid,
                "name": obj.get("name"),
                "description": obj.get("description",""),
                "tactics": obj.get("kill_chain_phases", [])
            })
        elif obj.get("type") == "x-mitre-tactic":
            external = obj.get("external_references", [])
            tid = None
            for ref in external:
                if ref.get("external_id","").startswith("TA"):
                    tid = ref["external_id"]
                    break
            if not tid: continue
            tactics.append({
                "id": tid,
                "name": obj.get("name"),
                "description": obj.get("description","")
            })
    return {"techniques": techniques, "tactics": tactics}

@app.route("/api/mitre/tactics", methods=["GET"])
def mitre_tactics():
    return jsonify(_load_mitre().get("tactics", []))

@app.route("/api/mitre/techniques", methods=["GET"])
def mitre_techniques():
    q = (request.args.get("q") or "").lower().strip()
    data = _load_mitre()
    tecs = data.get("techniques", [])
    if q:
        tecs = [t for t in tecs if q in (t.get("id","")+t.get("name","")+t.get("description","")).lower()]
    return jsonify(tecs[:200])

@app.route("/api/mitre/techniques/by_tactic/<tactic_id>", methods=["GET"])
def mitre_by_tactic(tactic_id):
    data = _load_mitre()
    out = []
    for t in data.get("techniques", []):
        phases = t.get("tactics", [])
        if any(p.get("phase_name","").upper()==tactic_id.upper() or p.get("kill_chain_name","")==tactic_id for p in phases):
            out.append(t)
    return jsonify(out[:200])

@app.route("/api/export/json", methods=["GET"])
def export_json():
    register = load_json(REGISTER_PATH, [])
    buf = io.BytesIO(json.dumps(register, ensure_ascii=False, indent=2).encode("utf-8"))
    buf.seek(0)
    return send_file(buf, mimetype="application/json", as_attachment=True, download_name="TTMM_Register.json")

@app.route("/api/export/csv", methods=["GET"])
def export_csv():
    register = load_json(REGISTER_PATH, [])
    if not register:
        return send_file(io.BytesIO(b""), mimetype="text/csv", as_attachment=True, download_name="TTMM_Register.csv")
    headers = sorted({k for r in register for k in r.keys()})
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=headers)
    w.writeheader()
    for r in register:
        w.writerow({k: r.get(k,"") for k in headers})
    data = io.BytesIO(buf.getvalue().encode("utf-8"))
    data.seek(0)
    return send_file(data, mimetype="text/csv", as_attachment=True, download_name="TTMM_Register.csv")

if __name__ == "__main__":
    app.run(debug=True, host='127.0.0.1', port=5500)
