import os, io, re, json, sqlite3, pickle, ipaddress, socket, threading, webbrowser
from datetime import datetime
from urllib.parse import urlparse
from functools import wraps

import pandas as pd
from flask import Flask, render_template, request, redirect, url_for, flash, session, jsonify
from werkzeug.utils import secure_filename
from sklearn.model_selection import train_test_split
from sklearn.base import clone
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier, ExtraTreesClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier
import joblib

from url_features import extract_features, FEATURE_NAMES

BASE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE, "data")
MODEL_DIR = os.path.join(BASE, "models")
UPLOAD_DIR = os.path.join(DATA_DIR, "uploads")
DB_PATH = os.path.join(DATA_DIR, "phishguard.db")
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(MODEL_DIR, exist_ok=True)

app = Flask(__name__, template_folder=os.path.join(BASE, "templates"),
            static_folder=os.path.join(BASE, "static"))
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key-before-deployment")
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024 * 1024
ALLOWED_EXTENSIONS = {"csv", "xlsx", "xls"}

MODEL_OPTIONS = {
    "Gradient Boosting Classifier": GradientBoostingClassifier(random_state=42),
    "Random Forest Classifier": RandomForestClassifier(n_estimators=250, random_state=42, class_weight="balanced", n_jobs=-1),
    "Extra Trees Classifier": ExtraTreesClassifier(n_estimators=250, random_state=42, class_weight="balanced", n_jobs=-1),
    "Decision Tree Classifier": DecisionTreeClassifier(max_depth=12, random_state=42, class_weight="balanced"),
    "Logistic Regression": LogisticRegression(max_iter=1500, class_weight="balanced"),
    "Support Vector Machine": LinearSVC(class_weight="balanced", random_state=42, dual="auto", max_iter=5000)
}

def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS scans(
            id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL,
            model TEXT NOT NULL, prediction TEXT NOT NULL, probability REAL,
            scanned_at TEXT NOT NULL)""")
        con.execute("""CREATE TABLE IF NOT EXISTS app_state(
            key TEXT PRIMARY KEY, value TEXT)""")
init_db()

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

def read_dataset(file_storage):
    name = file_storage.filename.lower()
    raw = file_storage.read()
    if name.endswith(".csv"):
        return pd.read_csv(io.BytesIO(raw))
    return pd.read_excel(io.BytesIO(raw))

def locate_columns(df):
    cols = {str(c).strip().lower(): c for c in df.columns}
    url_col = next((cols[k] for k in ["url", "uri", "website", "link", "domain"] if k in cols), None)
    label_col = next((cols[k] for k in ["label", "class", "status", "target", "result", "is_phishing"] if k in cols), None)
    return url_col, label_col

def normalize_label(value):
    if pd.isna(value): return None
    if isinstance(value, (int, float)):
        return int(value) if value in (0, 1) else None
    s = str(value).strip().lower()
    if s in {"1", "phishing", "malicious", "bad", "unsafe", "phish"}: return 1
    if s in {"0", "legitimate", "benign", "good", "safe", "normal"}: return 0
    return None

def load_saved_models():
    path = os.path.join(MODEL_DIR, "models.joblib")
    if os.path.exists(path):
        try: return joblib.load(path)
        except Exception: return {}
    return {}

def save_state(key, value):
    with db() as con:
        con.execute("INSERT OR REPLACE INTO app_state(key,value) VALUES(?,?)", (key, json.dumps(value)))

def get_state(key, default=None):
    with db() as con:
        row = con.execute("SELECT value FROM app_state WHERE key=?", (key,)).fetchone()
    return json.loads(row["value"]) if row else default

@app.route("/")
def home():
    return render_template("home.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        # Demo credentials; replace with a proper user database before public deployment.
        if request.form.get("username") == os.environ.get("ADMIN_USER", "admin") and request.form.get("password") == os.environ.get("ADMIN_PASSWORD", "admin123"):
            session["logged_in"] = True
            flash("Login successful!", "success")
            return redirect(url_for("upload"))
        flash("Invalid username or password.", "error")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


def train_dataset(file_storage, dataset_key):
    df = read_dataset(file_storage)
    url_col, label_col = locate_columns(df)
    if url_col is None or label_col is None:
        raise ValueError(f"{dataset_key}: Dataset must contain URL and label columns.")
    clean = pd.DataFrame({"url": df[url_col].astype("string").str.strip(), "label": df[label_col].map(normalize_label)})
    clean = clean.dropna()
    clean = clean[clean["url"].str.len() > 3]
    clean["label"] = clean["label"].astype(int)
    clean = clean.drop_duplicates(subset=["url"])
    if clean["label"].nunique() != 2 or len(clean) < 20 or clean["label"].value_counts().min() < 5:
        raise ValueError(f"{dataset_key}: Need at least 20 valid rows and at least five rows per label class (0 and 1).")

    print(f"[{dataset_key}] Validated {len(clean):,} URLs. Starting feature extraction...", flush=True)
    feature_rows = []
    total_rows = len(clean)
    valid_indices = []
    for index, (row_id, url) in enumerate(clean["url"].items(), start=1):
        try:
            feature_rows.append(extract_features(url))
            valid_indices.append(row_id)
        except (ValueError, UnicodeError):
            continue
        if index % 10000 == 0 or index == total_rows:
            print(f"[{dataset_key}] Feature extraction: {index:,}/{total_rows:,} URLs", flush=True)
    clean = clean.loc[valid_indices]
    if len(clean) < 20 or clean["label"].nunique() != 2 or clean["label"].value_counts().min() < 5:
        raise ValueError(f"{dataset_key}: Too few valid URLs in each class after parsing.")
    X = pd.DataFrame(feature_rows, columns=FEATURE_NAMES)
    y = clean["label"]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    trained, metrics = {}, {}
    for model_number, (name, estimator) in enumerate(MODEL_OPTIONS.items(), start=1):
        print(f"[{dataset_key}] Training model {model_number}/{len(MODEL_OPTIONS)}: {name}", flush=True)
        pipe = Pipeline([
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
            ("model", clone(estimator))
        ])
        pipe.fit(X_train, y_train)
        pred = pipe.predict(X_test)
        metrics[name] = {
            "accuracy": round(float(accuracy_score(y_test, pred))*100, 2),
            "precision": round(float(precision_score(y_test, pred, zero_division=0))*100, 2),
            "recall": round(float(recall_score(y_test, pred, zero_division=0))*100, 2),
            "f1": round(float(f1_score(y_test, pred, zero_division=0))*100, 2),
            "confusion_matrix": confusion_matrix(y_test, pred).tolist()
        }
        trained[name] = pipe
        print(f"[{dataset_key}] Finished: {name}", flush=True)
    overview = {
        "filename": secure_filename(file_storage.filename),
        "rows": int(len(clean)), "columns": int(df.shape[1]),
        "format": file_storage.filename.rsplit(".", 1)[-1].upper(),
        "trained_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    return trained, metrics, overview

def load_all_models():
    path = os.path.join(MODEL_DIR, "models.joblib")
    if os.path.exists(path):
        try:
            saved = joblib.load(path)
            # Backward compatibility with the original single-dataset version.
            if saved and all(isinstance(v, Pipeline) for v in saved.values()):
                return {"dataset_a": saved}
            return saved
        except Exception:
            return {}
    return {}

@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    overview = get_state("dataset_overview", {})
    if request.method == "POST":
        file_a = request.files.get("dataset_a")
        file_b = request.files.get("dataset_b")
        if not file_a or not file_a.filename or not file_b or not file_b.filename:
            flash("Please select BOTH Dataset A and Dataset B before submitting.", "error")
            return redirect(url_for("upload"))
        if not allowed_file(file_a.filename) or not allowed_file(file_b.filename):
            flash("Both files must be CSV, XLSX or XLS.", "error")
            return redirect(url_for("upload"))
        try:
            # Same feature extraction, same six algorithms, same 80/20 stratified split
            # and same random_state are applied independently to each dataset.
            print("=== Starting Dataset A ===", flush=True)
            models_a, metrics_a, overview_a = train_dataset(file_a, "Dataset A")
            print("=== Dataset A complete. Starting Dataset B ===", flush=True)
            models_b, metrics_b, overview_b = train_dataset(file_b, "Dataset B")
            print("=== Both datasets complete. Saving models and metrics ===", flush=True)
            all_models = {"dataset_a": models_a, "dataset_b": models_b}
            joblib.dump(all_models, os.path.join(MODEL_DIR, "models.joblib"))
            joblib.dump(FEATURE_NAMES, os.path.join(MODEL_DIR, "feature_names.joblib"))
            overview = {"dataset_a": overview_a, "dataset_b": overview_b}
            save_state("dataset_overview", overview)
            save_state("metrics", {"dataset_a": metrics_a, "dataset_b": metrics_b})
            flash("Both datasets were uploaded and all models were trained successfully.", "success")
            return redirect(url_for("performance"))
        except Exception as e:
            flash(str(e), "error")
    return render_template("upload.html", overview=overview)

@app.route("/scanner")
@login_required
def scanner():
    models = load_all_models()
    model_names = list(models.get("dataset_a", {}).keys())
    dataset_names = [("dataset_a", "Dataset A"), ("dataset_b", "Dataset B")]
    return render_template("scanner.html", model_names=model_names, dataset_names=dataset_names)

def scan_url(url, model_name, dataset_key="dataset_a"):
    if not url.strip() or any(c.isspace() for c in url.strip()):
        raise ValueError("Enter a valid URL without spaces.")
    if not re.match(r"^https?://", url.strip(), re.I):
        url = "http://" + url.strip()
    parsed = urlparse(url)
    if not parsed.netloc or "." not in parsed.netloc:
        raise ValueError("Enter a valid URL, such as https://example.com")
    models = load_all_models()
    selected_models = models.get(dataset_key, {})
    if not selected_models:
        raise ValueError(f"No trained model available for {dataset_key.replace('_', ' ').title()}. Upload both datasets first.")
    if model_name not in selected_models:
        raise ValueError("Selected model is not available for this dataset.")
    row = pd.DataFrame([extract_features(url)], columns=FEATURE_NAMES)
    model = selected_models[model_name]
    prediction = int(model.predict(row)[0])
    probability = float(model.predict_proba(row)[0][1]) if hasattr(model, "predict_proba") else None
    verdict = "UNSAFE" if prediction == 1 else "SAFE"
    with db() as con:
        con.execute("INSERT INTO scans(url,model,prediction,probability,scanned_at) VALUES(?,?,?,?,?)",
                    (url, f"{dataset_key.replace('_', ' ').title()} — {model_name}", verdict, probability, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    return {"url": url, "dataset": dataset_key, "model": model_name, "prediction": verdict,
            "probability": round(probability*100, 2) if probability is not None else None}

@app.route("/api/scan", methods=["POST"])
@login_required
def api_scan():
    data = request.get_json(silent=True) or request.form
    try:
        result = scan_url(str(data.get("url", "")).strip(),
                          str(data.get("model", "")),
                          str(data.get("dataset", "dataset_a")))
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route("/performance")
@login_required
def performance():
    return render_template("performance.html",
                           metrics=get_state("metrics", {}),
                           overview=get_state("dataset_overview", {}))

@app.route("/graphs")
@login_required
def graphs():
    return render_template("graphs.html", metrics=get_state("metrics", {}))

@app.route("/history")
@login_required
def history():
    with db() as con:
        rows = con.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 250").fetchall()
    return render_template("history.html", scans=rows)

@app.route("/api/history")
@login_required
def api_history():
    with db() as con:
        rows = con.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 250").fetchall()
    return jsonify([dict(r) for r in rows])

if __name__ == "__main__":
    port = int(os.environ.get("PHISHGUARD_PORT", "5000"))
    with socket.socket() as probe:
        while probe.connect_ex(("127.0.0.1", port)) == 0:
            port += 1
    address = f"http://127.0.0.1:{port}"
    print(f"Open {address} in your browser", flush=True)
    threading.Timer(1.5, lambda: webbrowser.open(address)).start()
    app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)
