# APK Security Frontend

This React/Vite dashboard uses the Android Security Engine API in the parent project.

From the repository root, start the backend in one terminal:

```powershell
.\venv\Scripts\python.exe api_server.py
```

Then start Vite in another terminal:

```powershell
cd frontend
npm install
npm run dev
```

Open the URL Vite prints, normally `http://localhost:5173`. The API defaults to `http://127.0.0.1:8765`. Override it by creating `.env.local` containing `VITE_API_BASE_URL=http://127.0.0.1:8765`, then restart Vite.

The dashboard calls `POST /api/analyze`, `GET /api/analyses`, and `GET /api/analyses/{analysis_id}`. Completed analysis response snapshots are stored under the backend's ignored `reports/api_results/` folder on the API host. The upload limit defaults to 100 MB.

The automated verdict is based on available static evidence and the model. It is not a human analyst confirmation, and model scores are not calibrated probabilities.
