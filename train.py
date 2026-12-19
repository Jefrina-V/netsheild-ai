import glob, json, os, random, time
import numpy as np, pandas as pd, joblib
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import accuracy_score, precision_recall_fscore_support, classification_report

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "datasets")
FRAC = 0.10
CAP = 20000
MIN_ROWS = 800
os.makedirs(os.path.join(BASE, "models"), exist_ok=True)
os.makedirs(os.path.join(BASE, "reports"), exist_ok=True)

def make_model():
    try:
        from xgboost import XGBClassifier
        return "XGBoost", XGBClassifier(n_estimators=150, max_depth=8, learning_rate=0.2,
                                        tree_method="hist", n_jobs=-1, random_state=42)
    except ImportError:
        from sklearn.ensemble import RandomForestClassifier
        return "RandomForest", RandomForestClassifier(n_estimators=150, n_jobs=-1, random_state=42)

def balance(X, y):
    keep = []
    for _, idx in y.groupby(y).groups.items():
        keep.extend(random.Random(42).sample(list(idx), min(len(idx), CAP)))
    return X.loc[keep], y.loc[keep]

def load_cicids():
    files = sorted(glob.glob(os.path.join(DATA, "CICIDS2017", "*.csv")))
    if not files:
        return None
    rng = random.Random(42)
    frames = []
    for f in files:
        print("  reading", os.path.basename(f))
        df = pd.read_csv(f, encoding="latin1", skipinitialspace=True, low_memory=False,
                         skiprows=lambda i: i > 0 and rng.random() > FRAC)
        df.columns = df.columns.str.strip()
        frames.append(df)
    df = pd.concat(frames, ignore_index=True)
    y = df.pop("Label").str.replace(r"[^\w\s\-]", "-", regex=True).str.strip()
    X = df.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan)
    ok = X.notna().all(axis=1)
    return balance(X[ok].reset_index(drop=True), y[ok].reset_index(drop=True))

def load_unsw():
    pat = os.path.join(DATA, "UNSW-NB15", "**", "*-set.csv")
    files = sorted(glob.glob(pat, recursive=True))
    if not files:
        return None
    df = pd.concat([pd.read_csv(f, low_memory=False) for f in files], ignore_index=True)
    y = df.pop("attack_cat").astype(str).str.strip()
    df = df.drop(columns=[c for c in ("id", "label") if c in df.columns])
    for c in df.select_dtypes(exclude="number").columns:
        df[c] = pd.factorize(df[c])[0]
    X = df.apply(pd.to_numeric, errors="coerce").fillna(0)
    return balance(X, y)

def run(name, X, y):
    counts = y.value_counts()
    rare = counts[counts < 20].index
    X, y = X[~y.isin(rare)], y[~y.isin(rare)]
    print(f"\n{name}: {len(X)} samples, {X.shape[1]} features, {y.nunique()} classes")
    if len(X) < MIN_ROWS:
        print(f"  Only {len(X)} samples: below the {MIN_ROWS} minimum, skipping.")
        return None
    print(y.value_counts().to_string())
    enc = LabelEncoder().fit(y)
    Xtr, Xte, ytr, yte = train_test_split(X, enc.transform(y), test_size=0.2, stratify=y, random_state=42)
    algo, model = make_model()
    t = time.time()
    model.fit(Xtr, ytr)
    pred = model.predict(Xte)
    p, r, f, _ = precision_recall_fscore_support(yte, pred, average="weighted", zero_division=0)
    m = {"dataset": name, "algorithm": algo, "samples": len(X), "train": len(Xtr), "test": len(Xte),
         "accuracy": round(accuracy_score(yte, pred), 4), "precision": round(p, 4),
         "recall": round(r, 4), "f1": round(f, 4), "seconds": round(time.time() - t)}
    text = classification_report(yte, pred, labels=range(len(enc.classes_)), target_names=enc.classes_, zero_division=0)
    with open(os.path.join(BASE, "reports", f"{name}.txt"), "w", encoding="utf-8") as fh:
        fh.write(json.dumps(m, indent=2) + "\n\n" + text)
    joblib.dump({"model": model, "classes": list(enc.classes_), "features": list(X.columns)},
                os.path.join(BASE, "models", f"{name}.joblib"))
    print(text)
    print(json.dumps(m, indent=2))
    return m

if __name__ == "__main__":
    results = []
    for name, loader in (("CICIDS2017", load_cicids), ("UNSW-NB15", load_unsw)):
        print(f"\nLoading {name} ...")
        data = loader()
        if data is None:
            print(f"  No CSV files found under datasets/{name}")
            continue
        m = run(name, *data)
        if m:
            results.append(m)
    with open(os.path.join(BASE, "reports", "metrics.json"), "w") as fh:
        json.dump(results, fh, indent=2)
    print("\nSaved models/ and reports/.")
