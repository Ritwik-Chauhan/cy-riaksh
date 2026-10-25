# Android APK Security Analyzer

A local tool that inspects Android APK files, combines a machine-learning (ML) model with static security rules, and returns an evidence report. It does not run the APK. Its verdict is an automated screening result, not a guarantee that an app is safe or malicious.

## What happens to an uploaded APK

1. The backend checks and parses the APK, then extracts metadata, manifest permissions/components, DEX API references and strings, signing information, native libraries, and other static indicators.
2. Individual analyzers report their findings and whether they completed, had warnings, or failed. Missing data is shown as unavailable; it is not silently treated as a clean result.
3. The ML feature aligner maps extracted observations to the model's training features and reports coverage. Unsupported inputs are median-imputed by the model pipeline; low coverage lowers confidence.
4. A Random Forest returns a predicted class and model scores. These scores are **not calibrated probabilities**.
5. Static heuristics independently score selected permission, API, and secret-like evidence for review. The heuristic score is also **not a malware probability**.
6. The final binary verdict requires both checks to agree. If they disagree or evidence is incomplete, the result is `NOT_DETERMINED` and includes reasons.
7. The backend saves JSON evidence and a readable Markdown investigation report. The frontend continues to receive the same main response fields and report links.

## Combined verdict policy

| ML result | Static heuristic result | Final result |
|---|---|---|
| `MALICIOUS` | `SUSPICIOUS` (HIGH or CRITICAL static review score) | `MALICIOUS` |
| `BENIGN` | `LOW_SUSPICION` (LOW static review score) | `BENIGN` |
| Any disagreement, MEDIUM heuristic score, or unavailable check | — | `NOT_DETERMINED` |

A `BENIGN` result means both automated checks agreed under this project's rules. It does not prove the APK is harmless. A `MALICIOUS` result is a strong screening flag, not proof of intent or runtime behavior. Read the reasons and analyzer coverage for every result. The static-risk score and ML scores remain separately available in the report.

## Requirements

- Windows PowerShell (commands below use the project's existing `venv`).
- Python dependencies from `requirements.txt` installed in that environment.
- Node.js and npm only if you want to run the React frontend.
- The bundled dataset and its feature metadata for ML predictions.

## Separate TUANDROMD benchmark subset

The repository includes the UCI [TUANDROMD dataset](https://archive.ics.uci.edu/dataset/855/tuandromd) as a separate external benchmark source. TUANDROMD has 4,465 preprocessed rows and 241 input features. This project prepares a project-specific subset containing only the **84 canonical Android permission features** that can be matched exactly to the existing `Permission / Feature Vector` feature group. Ambiguous suffix-only matches, API-presence features, and unrelated UCI columns are left out because they do not map reliably to this project's current feature schema.

The prepared files are:

- `APK-Malware-Dataset(2025)/TUANDROMD-project-permission-subset.csv` — 4,329 retained rows, 84 mapped features, a `Label` column (`malware` or `goodware`), and `source_row` for traceability to the source CSV row.
- `APK-Malware-Dataset(2025)/TUANDROMD-project-permission-subset.metadata.json` — source, license, selected features, label counts, and filtering details.
- `APK-Malware-Dataset(2025)/tuandromd_uci.zip` — the original downloaded UCI archive.

The preparation excludes rows with missing or unsupported labels, and removes all rows in projected-feature groups that have conflicting labels. Recreate the subset from the project root with:

```powershell
.\venv\Scripts\python.exe src\prepare_tuandromd_project_subset.py
```

This dataset is **kept separate**: it is not appended to `APK-Malware-Dataset(2025).csv`, is not used to train or alter the production model, and does not participate in live APK verdicts. Use it for separate benchmarking or later, carefully validated experiments. It is an imbalanced, preprocessed feature dataset—not a collection of APK files—and its rows do not provide APK hashes or family/time splits. Results on it alone should not be presented as proof that the production model is reliable on new-world APKs. The UCI dataset is distributed under CC BY 4.0; retain attribution if redistributing derived data.

## Probability calibration

The bundled training set currently leaves only 97 eligible unique examples (73 `YES`, 24 `NO`) after excluding ambiguous negatives and duplicates. The remaining `NO` examples are not independently verified benign APKs. This is not enough evidence to claim reliable probability calibration, so the project does not create a calibrator from the bundled set. The TUANDROMD subset is also unsuitable for calibrating this production model because it has a different feature schema and contains preprocessed rows rather than APKs scored by this exact model.

To calibrate later, collect independently labeled APKs that were not used to train the production model, run them through the same frozen model, and create a CSV with these columns:

```text
apk_sha256,label,model_score_malicious,split,model_fingerprint
```

Use `MALICIOUS`/`BENIGN` labels (or `YES`/`NO`), the raw `ml_classification.raw_model_scores.MALICIOUS` value, the `model_fingerprint` returned in the analysis, and a preassigned `calibration` or `test` split. Keep APK hashes unique and, where possible, separate app families and collection dates across splits. The script enforces at least 50 examples of each class in **each** split (a minimum floor, not a guarantee of statistical adequacy). It fits sigmoid calibration on the calibration split and compares Brier score and expected calibration error on the independent test split. It saves an artifact only if both checks improve or hold as required:

```powershell
.\venv\Scripts\python.exe src\calibrate_model_scores.py .\reports\labeled_model_scores.csv --output-dir .\reports\model_cache
```

If the artifact passes and its model fingerprint matches the currently loaded model, CLI/API analysis uses calibrated scores and a 0.50 probability cutoff; otherwise it keeps the existing uncalibrated score and threshold. Restart the backend after creating an artifact so it loads the current model bundle. Calibration can improve score reliability; it cannot improve malware recall, fix missing feature coverage, validate uncertain labels, or prove future APKs are safe. Do not use the 0.155 raw-score threshold as a probability cutoff.

From the project root (`D:\AndroidSecurityEngine`):

```powershell
.\venv\Scripts\Activate.ps1
```

If the virtual environment has not been created yet:

```powershell
py -3.10 -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Run analysis from the terminal

Analyze an APK and write reports under `reports/`:

```powershell
.\venv\Scripts\python.exe main.py "D:\path\to\sample.apk"
```

Choose an output JSON path:

```powershell
.\venv\Scripts\python.exe main.py "D:\path\to\sample.apk" --output .\reports\sample_unified_evidence.json
```

Skip ML alignment (static analyzers still run):

```powershell
.\venv\Scripts\python.exe main.py "D:\path\to\sample.apk" --no-ml-align
```

The terminal prints the final automated verdict, the model's separate scores, key reasons, coverage, and report paths. `NOT_DETERMINED` is an intentional outcome when the two checks do not corroborate one another.

## Run the backend and frontend

Open two PowerShell terminals at the project root.

**Terminal 1 — backend API:**

```powershell
.\venv\Scripts\python.exe api_server.py
```

The API listens at `http://127.0.0.1:8765` by default.

**Terminal 2 — React/Vite frontend:**

```powershell
cd frontend
npm install
npm run dev
```

Open the local URL printed by Vite, usually `http://localhost:5173`. The frontend uses `http://127.0.0.1:8765` as its API by default. To override it, create `frontend/.env.local` containing:

```text
VITE_API_BASE_URL=http://127.0.0.1:8765
```

Restart Vite after changing this setting. The backend binds to localhost by default. Configure `ANDROID_SECURITY_CORS_ORIGINS` if the frontend runs from another origin, and `ANDROID_SECURITY_MAX_UPLOAD_BYTES` to change the upload limit (default 100 MB).

## API and reports

| Endpoint | Purpose |
|---|---|
| `GET /api/health` | Backend readiness and upload-size limit |
| `POST /api/analyze` | Analyze an APK sent as multipart field `file` |
| `GET /api/analyses` | List analyses saved on this backend |
| `GET /api/analyses/{analysis_id}` | Retrieve a saved analysis response |
| `GET /api/model/evaluation` | Training/holdout evaluation information |
| `GET /api/reports/{analysis_id}/unified` | Full unified evidence JSON |
| `GET /api/reports/{analysis_id}/correlated` | Correlated evidence and static-risk information |
| `GET /api/reports/{analysis_id}/aligned_features` | Model-aligned features and availability states |
| `GET /api/reports/{analysis_id}/investigation_report` | Readable Markdown investigation report |

The upload response retains its established frontend fields: `assessment`, `ml_classification`, `risk_assessment`, `apk`, `analyzer_coverage`, `analyzer_issues`, `correlated_findings`, and `reports`. `assessment.final_verdict` still carries the final status. The verdict also includes the ML result, basis, confidence, reasons, static heuristic result, model scores, and static-risk category. Existing report routes and report formats remain available.

Analysis history is stored on the backend machine under `reports/api_results/`; it is not shared across machines. Use the report URLs returned by the API rather than relying on server filesystem paths.

## Model and dataset limitations

The bundled dataset has 450 rows: 73 `YES`, 369 `NO`, and 8 unknown labels. A major problem is that 339 `NO` rows have “heuristic: possible …” warnings and another 6 mention suspicious behavior. The trainer excludes these 345 ambiguous negatives rather than teaching the model they are benign. This leaves a very small training set, and even the remaining 24 negatives are not independently confirmed clean APKs. The model is experimental and its holdout metrics are unstable.

Do not create synthetic malware rows or change labels just to increase malware counts. A responsible dataset expansion needs real APKs, provenance (hash, source, collection and scan dates), independently defined labels, duplicate/family handling, and the same feature extraction used by this project. The [CICMalDroid 2020 dataset](https://www.unb.ca/cic/datasets/maldroid-2020.html) is a possible research source, but its feature schema is different and its CSV must not be appended directly. Re-extract any acquired APKs using this project's feature pipeline. [AndroZoo](https://androzoo.uni.lu/api_doc) documents VirusTotal detection counts and scan dates; access is subject to its conditions.

## Static-analysis boundaries

- The APK is not executed; dynamic behavior, screenshots, actual network traffic, and exfiltration are not observed.
- API references, declared permissions, strings, and endpoints are static clues; they do not prove code execution or intent.
- Signature verification depends on an available verifier (`apksigner`, or limited v1 fallback). A verified signature proves integrity under a signing key, not that the signer is trusted.
- Permission protection levels are resolved from bundled Android definitions where possible. Custom or unresolved permissions remain `UNKNOWN`.
- ATT&CK Mobile mappings represent rule-based capability correlations, not confirmed technique execution.
- Analyzer warnings and failures are included so reviewers can see when an assessment is incomplete.

## Project files that define frontend behavior

| File | Frontend-facing responsibility |
|---|---|
| `api_server.py` | Upload API, response JSON, CORS, history, and report downloads |
| `src/verdict.py` | Combines ML and heuristics; preserves verdict fields and reasons |
| `src/heuristics.py` | Converts the existing static-risk assessment into a fusion signal |
| `src/train_baseline.py` | ML training, prediction, model scores, feature coverage, and explanations |
| `src/risk_assessor.py` | Evidence-linked static review score and categories |
| `src/ml_feature_aligner.py` | Feature schema, alignment values, and availability states |
| `src/report_generator.py` | Unified report schema, analyzer coverage, and report generation |
| `src/evidence_correlator.py` | Correlated findings and their summary |
| `src/investigation_report.py` | Human-readable Markdown report |
| `src/analyzers/` and `src/permission_analyzer.py` | Analyzer evidence schemas, statuses, and limitations |
| `frontend/src/App.jsx` and `frontend/src/App.css` | UI rendering and presentation (not changed by verdict fusion) |

Keep API response keys stable when changing analysis logic. The UI should render `NOT_DETERMINED`, show the reasons and coverage, and keep static review scores separate from model scores. Never label model scores or heuristic points as probabilities.

## Train and evaluate the model

```powershell
.\venv\Scripts\python.exe -m src.train_baseline
```

This writes `reports/random_forest_evaluation.json`. The evaluation uses a stratified holdout and cross-validation, and selects the operating threshold using training-partition out-of-fold predictions. These evaluations do not prove performance on newer or independently sourced APKs. Review the dataset exclusions and evaluation report before relying on a score.

The first run trains and evaluates the model, which can take time. The resulting local model bundle is cached under `reports/model_cache/` and reused by later CLI runs and API server restarts. The cache fingerprint includes the dataset, feature metadata, and training/alignment code; changing any of these triggers retraining. The cache is generated locally and is ignored by Git.

For static analysis, the backend also shares one Androguard APK/DEX analysis across the manifest, certificate, API, string, network, and packer analyzers during a single report run. This avoids several analyzers independently reopening and decoding the same APK. The shared analysis is kept only for that APK request.

## Tests

```powershell
.\venv\Scripts\python.exe -m unittest discover -v
```
