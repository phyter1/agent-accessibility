# Backend Template: FastAPI

## Run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

## Included Endpoints

- `GET /.well-known/aas.json`
- `GET /.well-known/aas-handshake.json`
- `POST /v1/tasks`
- `GET /v1/tasks/{task_id}`
- `DELETE /v1/accounts/{account_id}` (requires approval token)
