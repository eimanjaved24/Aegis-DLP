"""
Aegis-DLP phishing-service.

Thin HTTP wrapper around the two scikit-learn classifiers in
../ml-models/phishing and ../ml-models/email-phishing. Exists because the
manager backend is Node/Express -- it can't load a joblib model in-process
-- so this runs as its own small Python service and the backend calls it
over HTTP, the same "different runtime, talk over a narrow API" shape as
the C# agent talking to the Express backend.

Deliberately does NOT modify predict.py / predict_email.py / features.py /
email_features.py -- those are unchanged from the ml-models handoff. This
file only fixes their relative MODEL_PATH (which assumes the process's
current working directory is the model's own folder -- true when you run
`python predict.py` by hand from inside that folder, not true when this
service is launched from elsewhere) by pointing each module's MODEL_PATH
at an absolute path before the first prediction call. Reassigning a
module-level global from outside the module is safe here (no per-request
race: it happens once, at import time, before any request is served) and
is preferred over the alternative of `os.chdir()`-ing per request, which
would be a real race condition under concurrent requests.

Auth: a single shared-secret header (X-Internal-Token), matching the
"the agent never holds a Supabase key, only the Manager's own token"
posture already used elsewhere in this project -- this service should
never be reachable from outside the manager backend's own network, and
this header is a cheap guard against it being hit directly by mistake or
by something else on the box, not a replacement for real network
isolation (firewall/localhost-only binding still matters).
"""
from dotenv import load_dotenv
load_dotenv()

import os
import sys

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
URL_MODEL_DIR = os.path.join(BASE_DIR, "..", "ml-models", "phishing")
EMAIL_MODEL_DIR = os.path.join(BASE_DIR, "..", "ml-models", "email-phishing")

sys.path.insert(0, URL_MODEL_DIR)
sys.path.insert(0, EMAIL_MODEL_DIR)

import predict as url_predict_module  # noqa: E402  (ml-models/phishing/predict.py)
import predict_email as email_predict_module  # noqa: E402  (ml-models/email-phishing/predict_email.py)

# See module docstring -- these were "model.joblib" / "email_model.joblib",
# relative to whatever the process's CWD happened to be.
url_predict_module.MODEL_PATH = os.path.join(URL_MODEL_DIR, "model.joblib")
email_predict_module.MODEL_PATH = os.path.join(EMAIL_MODEL_DIR, "email_model.joblib")

INTERNAL_TOKEN = os.environ.get("PHISHING_SERVICE_TOKEN")

app = FastAPI(title="Aegis-DLP phishing-service")


def _check_token(x_internal_token: str | None) -> None:
    # Fails closed: an unset PHISHING_SERVICE_TOKEN env var means every
    # request is rejected, not silently unauthenticated. Set it to the
    # same value the manager backend's PHISHING_SERVICE_TOKEN env var
    # uses (see manager/server/.env.example) before starting this service.
    if not INTERNAL_TOKEN or x_internal_token != INTERNAL_TOKEN:
        raise HTTPException(status_code=401, detail="invalid or missing X-Internal-Token")


class UrlRequest(BaseModel):
    url: str


class EmailRequest(BaseModel):
    subject: str = ""
    body: str = ""
    sender: str = ""
    urls: int = 0


@app.get("/health")
def health():
    # Deliberately doesn't require the token -- a liveness probe (Docker
    # healthcheck, uptime monitor) shouldn't need a secret just to ask
    # "are you up", and it reveals nothing sensitive.
    return {"status": "ok"}


@app.post("/predict/url")
def predict_url(req: UrlRequest, x_internal_token: str | None = Header(default=None)):
    _check_token(x_internal_token)
    if not req.url or not req.url.strip():
        raise HTTPException(status_code=400, detail="url must not be empty")
    return url_predict_module.predict(req.url)


@app.post("/predict/email")
def predict_email(req: EmailRequest, x_internal_token: str | None = Header(default=None)):
    _check_token(x_internal_token)
    if not req.subject.strip() and not req.body.strip():
        raise HTTPException(status_code=400, detail="subject and body must not both be empty")
    return email_predict_module.predict(
        subject=req.subject, body=req.body, sender=req.sender, urls=req.urls
    )
