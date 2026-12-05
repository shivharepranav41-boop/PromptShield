# PromptShield Backend (FastAPI)

Deployable starter backend for the PromptShield project plan.

## Included
- Prompt input scanner with rule-based indicators and Hinglish examples
- 0-100 risk score: Safe / Suspicious / Malicious
- Policy thresholds and allow / warn / block / sanitize actions
- Output scanner for common sensitive-data patterns (masking)
- Indirect document/text instruction check
- SQLite scan logging and dashboard statistics
- Policy read/update endpoints
- Safe built-in Attack Lab sample tests
- FastAPI interactive API docs at `/docs`

## Run locally (Windows PowerShell)
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app:app --reload
```
If PowerShell blocks activation, use:
```powershell
py -m pip install -r requirements.txt
py -m uvicorn app:app --reload
```
Open http://127.0.0.1:8000/docs

## Render deployment
1. Upload the `backend` folder contents to a GitHub repository (or put this folder in your existing repo).
2. In Render choose **New + > Web Service** and connect the GitHub repository.
3. If backend is in a subfolder named `backend`, set **Root Directory** to `backend`.
4. Build Command: `pip install -r requirements.txt`
5. Start Command: `uvicorn app:app --host 0.0.0.0 --port $PORT`
6. Deploy. Test `https://YOUR-SERVICE.onrender.com/health` and `/docs`.
7. Set `FRONTEND_ORIGIN` to your deployed frontend URL in Render Environment if you want to restrict browser access to that frontend.

## API endpoints
- `GET /health`
- `POST /api/scan/input` body: `{"text":"...","source":"web"}`
- `POST /api/scan/output` body: `{"text":"...","source":"chatbot"}`
- `POST /api/scan/indirect` body: `{"text":"...","source":"document"}`
- `GET /api/dashboard/stats`
- `GET /api/logs?limit=50`
- `GET /api/policies`
- `PUT /api/policies`
- `POST /api/attack-lab/run`

## Important scope note
This is a working minor-project backend foundation using a transparent rule-based detector and SQLite. It is not a production-grade firewall or a trained ML model. The project plan's later major-project items (trained DistilBERT classifier, real LLM API proxy integration, authentication/roles, PostgreSQL, WebSocket live updates, Telegram/email alerts, PDF/CSV reports, Docker and CI) can be added in later phases. Validate detection quality and masking patterns before using with real user data.
