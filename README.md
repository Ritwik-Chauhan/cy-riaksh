# Android APK Static Analysis Engine

This project extracts static evidence from Android APK files and predicts the dataset's `detected` label with a Random Forest trained on the included dataset. It does not run APKs or contact extracted endpoints. The model prediction is an indicator for review, not proof of malicious intent.

## Run the analysis pipeline

From the project directory, use the existing Windows virtual environment:

```powershell
.\venv\Scripts\python.exe main.py .\ApiDemos-debug.apk
```

Pass another APK path to analyze a different file. Optional flags:

```powershell
.\venv\Scripts\python.exe main.py "D:\path\to\sample.apk" --output .\reports\sample.json
.\venv\Scripts\python.exe main.py "D:\path\to\sample.apk" --no-ml-align
```

By default, the pipeline writes unified evidence, correlated evidence, and dataset-aligned features under `reports/`. It trains/evaluates the Random Forest and attaches its prediction and coverage-qualified automated verdict to the APK reports. Analyzer failures are recorded independently so successful results remain available.

## Frontend upload API

Start the local backend with:

```powershell
.\venv\Scripts\python.exe api_server.py
```

The server listens on `http://127.0.0.1:8765`. Send an APK as `multipart/form-data` under the field name `file` to `POST /api/analyze`. The response includes the ML prediction and reasons, forest scores and threshold, static risk score and contributors, aligned model features, analyzer coverage, and correlated findings. The JSON report URLs returned by the API can be fetched from the same server. `GET /api/health` checks readiness. The forest and its evaluation are cached after the first request. Configure `ANDROID_SECURITY_CORS_ORIGINS` with comma-separated frontend origins and `ANDROID_SECURITY_MAX_UPLOAD_BYTES` to set deployment limits.

Example browser call:

```javascript
const form = new FormData();
form.append("file", apkFile);
const response = await fetch("http://127.0.0.1:8765/api/analyze", {
  method: "POST",
  body: form,
});
const result = await response.json();
```

## Train and evaluate the Random Forest

Train and evaluate the dataset-aligned Random Forest with:

```powershell
.\venv\Scripts\python.exe -m src.train_baseline
```

The model uses the metadata-defined 505 input features and `detected` (`YES` or `NO`) target. It excludes unknown target labels and duplicate feature vectors, evaluates a fixed 0.5 decision threshold on a separate holdout, then fits a fresh model on all eligible rows for APK predictions. The 0.5 cutoff means the APK is classified as malicious only when the Random Forest's malicious score is at least its benign score. Evaluation is written to `reports/random_forest_evaluation.json` with a confusion matrix, error rates, and out-of-fold threshold trade-offs. APK features stay in dataset order; unsupported values remain null in the aligned JSON and are median-imputed at prediction time. Reports identify imputed features and include per-feature score changes versus training medians. These are model sensitivity explanations, not causal proof. Scores are not calibrated probabilities.

## Tests

```powershell
.\venv\Scripts\python.exe -m unittest discover -v
```

## Analysis limits

The DEX string analyzers inspect DEX strings only; the unified IoC extractor separately scans printable strings in APK archive entries. Static references do not establish runtime behavior. The risk score is a capped, explainable review-priority heuristic, not a calibrated probability. ML classification and AI-generated reasoning are not integrated into the per-APK pipeline. Analyzer warnings and coverage limits are included in the report.

The report's static risk score is a capped, explainable review-priority heuristic. It is not a calibrated probability. When the Random Forest has enough extracted features, `verdict.final_verdict_status` and the upload response's `assessment.final_verdict` now contain its `MALICIOUS` or `BENIGN` classification. The verdict also includes its basis, a coverage-based confidence grade, feature coverage, and human-readable reasons. If model coverage is below the predictor's minimum, the status remains `NOT_DETERMINED`. This is an automated static-analysis verdict, not human confirmation; model scores are not calibrated probabilities, and analyzer warnings remain visible.
