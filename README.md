# Android APK Static Analysis Engine

This backend extracts static evidence from Android APK files, correlates findings, and optionally predicts the dataset's `detected` label with a Random Forest. APKs are not executed and no extracted endpoint is contacted. Static capability matches, model scores, and the review-priority score are indicators for human review, not proof of malicious behavior.

## Run one APK analysis

From the project directory, use the existing Windows virtual environment:

```powershell
.\venv\Scripts\python.exe main.py .\ApiDemos-debug.apk
```

Pass another APK path to analyze a different file. Optional flags:

```powershell
.\venv\Scripts\python.exe main.py "D:\path\to\sample.apk" --output .\reports\sample_unified_evidence.json
.\venv\Scripts\python.exe main.py "D:\path\to\sample.apk" --no-ml-align
```

The pipeline writes unified evidence, correlated findings, aligned ML features, model evaluation, and a readable Markdown investigation report under `reports/`. The response preserves analyzer coverage and failure details so missing evidence is visible.

## Start the API backend

```powershell
.\venv\Scripts\python.exe api_server.py
```

The service listens on `http://127.0.0.1:8765` by default. Upload an APK using `multipart/form-data` field `file` to `POST /api/analyze`:

```javascript
const form = new FormData();
form.append("file", apkFile);
const response = await fetch("http://127.0.0.1:8765/api/analyze", {
  method: "POST",
  body: form,
});
const result = await response.json();
```

### API routes

| Route | Purpose |
|---|---|
| `GET /api/health` | Backend readiness and upload size limit |
| `POST /api/analyze` | Analyze an APK upload and return a frontend-ready JSON response |
| `GET /api/analyses` | List completed analyses saved on this backend |
| `GET /api/analyses/{analysis_id}` | Retrieve a saved frontend-ready analysis response |
| `GET /api/model/evaluation` | Holdout metrics and threshold analysis |
| `GET /api/reports/{analysis_id}/unified` | Full evidence report JSON |
| `GET /api/reports/{analysis_id}/correlated` | Correlated findings, risk, and ATT&CK references JSON |
| `GET /api/reports/{analysis_id}/aligned_features` | Dataset-aligned feature values and availability states |
| `GET /api/reports/{analysis_id}/investigation_report` | Readable Markdown investigation report |

The upload response includes these primary fields:

- `apk`: original filename, package/version/SDK details, file size, and MD5/SHA-1/SHA-256 hashes.
- `assessment`: final automated verdict, basis, confidence grade, reasons, model scores, decision threshold, and static risk summary.
- `ml_classification`: prediction, uncalibrated forest scores, explanations, missing features, model metrics, and feature coverage.
- `risk_assessment`: bounded review-priority score, category, evidence contributors, and interpretation.
- `native_libraries`: `.so` inventory, ABI, ELF metadata, SHA-256, and printable-string indicators.
- `packer_analysis`: known packer marker strings/paths and dynamic-loading API markers, with low-confidence limitations.
- `mitre_attack_mapping`: potentially relevant ATT&CK Mobile techniques with source evidence and caveats.
- `aligned_features`: features, per-feature status, and alignment summary. A null feature means unavailable, not zero.
- `analyzer_coverage` and `analyzer_issues`: completed, warning, failed, skipped, and not-performed analysis stages.
- `correlated_findings`: grouped permission, manifest, API, native, network, IOC, and signing evidence.
- `reports`: route paths for downloading each detailed report.

Use the `reports` paths returned by the upload response. Do not read files directly from `reports/api_results`; those paths are server storage. The backend binds to localhost by default. Set `ANDROID_SECURITY_CORS_ORIGINS` to comma-separated frontend origins and `ANDROID_SECURITY_MAX_UPLOAD_BYTES` to change configured browser origins and upload size.

## Run the integrated frontend

The React/Vite frontend is in `frontend/`. Use two PowerShell terminals from the repository root. Start the backend in the first:

```powershell
.\venv\Scripts\python.exe api_server.py
```

In the second, install the frontend dependencies and start Vite:

```powershell
cd frontend
npm install
npm run dev
```

Open the local URL printed by Vite (normally `http://localhost:5173`). The frontend calls the backend at `http://127.0.0.1:8765` by default. To change that, create `frontend/.env.local` with `VITE_API_BASE_URL=http://127.0.0.1:8765`, then restart Vite. `.env.local`, `node_modules/`, and generated builds are ignored by Git.

New results and analysis history are saved beneath `reports/api_results/` on the backend. The history list is therefore specific to the machine running the API; it is not a shared database. The frontend accepts APK files up to the backend's default 100 MB limit.

The frontend reads the API contract above; these files define its response fields and analysis behavior:

| File | What it defines for the frontend |
|---|---|
| `api_server.py` | Upload request, response JSON, CORS, error responses, and report download routes |
| `src/verdict.py` | `assessment.final_verdict`, verdict basis, confidence grade, and human-readable reasons |
| `src/train_baseline.py` | ML prediction/status, score semantics, threshold, feature coverage, explanations, holdout and cross-validation metrics |
| `src/ml_feature_aligner.py` | Dataset feature order, feature values, `AVAILABLE`/`PARTIAL`/`UNAVAILABLE` states, and null handling |
| `src/static_indicator_analyzer.py` | Suspicious API references with caller signature and DEX instruction context |
| `src/analyzers/hardcoded_data_analyzer.py` | Redacted secret candidates with DEX string-to-caller method cross-references |
| `src/analyzers/certificate_analyzer.py` | Signer certificate details and scheme-aware APK signature verification status |
| `src/permission_analyzer.py` | Target-SDK-specific protection levels and separate heuristic review indicators |
| `src/risk_assessor.py` | Static review-priority score, scale, categories, evidence contributors, and caveats |
| `src/report_generator.py` | Unified evidence schema, analyzer coverage, and normalized findings |
| `src/evidence_correlator.py` | Correlated finding groups and correlation summary |
| `src/analyzers/` | Individual analyzer output schemas and their warnings/limitations |
| `src/analyzers/native_library_analyzer.py` | Native `.so` inventory and static printable-string matches |
| `src/analyzers/packer_analyzer.py` | Known packer and dynamic-code-loading string markers |
| `src/mitre_attack_mapper.py` | ATT&CK Mobile mapping schema and static-evidence caveats |
| `src/investigation_report.py` | Downloadable Markdown report structure |
| `reports/random_forest_evaluation.json` | Current holdout metrics for the model-performance panel |

The UI presents `assessment.final_verdict`, its basis, confidence, and reasons. It also shows static review-priority information separately. Do not label forest scores as probabilities, display missing aligned features as zero, or call an automated verdict a human analyst decision.

The UI should display `NOT_DETERMINED` and analyzer coverage as first-class states. Do not label forest scores as probabilities, display missing aligned features as zero, or call the automated verdict a human analyst decision.

## Current analysis coverage

The static pipeline now reports APK details and file hashes; manifest components, exported declarations, intent-filter data, accessibility/device-admin/overlay/cleartext/debuggable observations; target-SDK-specific Android permission protection levels from AOSP permission definitions bundled with Androguard, with custom/unknown permissions preserved as `UNKNOWN`; signer certificate details and cryptographic verification status; DEX API references with caller signatures and instruction windows; DEX secret/string matches with method cross-references; archive-wide printable IoCs and cloud-service endpoint candidates; native `.so` inventory and printable-string indicators; known packer and dynamic-loading string markers; static ATT&CK Mobile correlations; a Critical/High/Medium/Low review-priority category; correlated JSON; and a structured Markdown investigation report.

Runtime expectations in the judges' brief—emulator behavior, screenshots, actual network traffic, and confirmed data exfiltration—are explicitly marked `NOT_PERFORMED`. They require a separately configured isolated Android emulator and packet-capture environment; no emulator integration is configured for this backend. Signature verification uses Android `apksigner` when found on `PATH` or under `ANDROID_SDK_ROOT`/`ANDROID_HOME`; the Java `jarsigner` fallback is restricted to APK v1 signatures. When no suitable verifier exists, the report says `UNAVAILABLE_TOOL`; it never reports certificate extraction as successful verification. A verified signature establishes integrity under its signer key, not signer trust. Permission level data is selected for the APK's target SDK; custom permissions and levels absent from the bundled AOSP definitions remain `UNKNOWN`.

ATT&CK Mobile references are rule-based static capability correlations, not technique-execution claims. See [MITRE ATT&CK Mobile techniques](https://attack.mitre.org/techniques/mobile/) and the per-technique source links in each report.

## Train and evaluate the Random Forest

```powershell
.\venv\Scripts\python.exe -m src.train_baseline
```

The model uses the metadata-defined 505 input features and `detected` (`YES` or `NO`) target. It excludes unknown labels and duplicate feature vectors, selects the operating threshold from out-of-fold predictions on the training partition to maximize balanced accuracy, evaluates that threshold on a separate holdout, then fits a fresh model on all eligible rows. Evaluation includes holdout metrics, threshold trade-offs, and fixed-threshold 5-fold out-of-fold metrics. Unsupported APK features stay null in the aligned report and are median-imputed only inside the model pipeline. Predictions with less than 80% extracted-feature coverage are marked low confidence; forest scores are not calibrated probabilities. The returned feature explanations are sensitivity comparisons, not causal explanations.

The bundled data currently contains only 450 rows before filtering (369 `NO`, 73 `YES`, and 8 unknown labels). Cross-validation makes the evaluation less dependent on one split, but it cannot make this dataset representative. A reliable production claim still requires additional independently sourced APKs, verified labels, temporal and family-level deduplication, and a held-out external test set. Do not add synthetic rows or tune against the external holdout.

## Tests

```powershell
.\venv\Scripts\python.exe -m unittest discover -v
```

## Interpretation limits

The included dataset is small and imbalanced, so holdout performance is unstable and cannot establish real-world generalization. Static references do not establish runtime behavior. Extracted endpoints do not establish that a connection was made or that data was exfiltrated. The risk score is a capped review-priority heuristic, not a malware probability. Automated ML classifications are not human confirmation; analyzer warnings and coverage limits remain part of the result.
