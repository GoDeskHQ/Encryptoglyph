"""``/v2``: the persistent service API for apps and operators.

Auth (EG-02):
* Apps: ``Authorization: Bearer egs_<id>_<secret>`` (service principal, scoped by key prefix).
* Operators: ``X-EG-Operator: <session>`` from the emailed-code login. Never TOTP.
"""

from __future__ import annotations

import re

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from .mailer import MailError
from .principals import Principal
from .services import Services

_REQ = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


def _fail(status: int, error: str) -> JSONResponse:
    return JSONResponse({"error": error}, status_code=status)


def request_id(request: Request) -> str:
    rid = request.headers.get("x-request-id", "")
    return rid if _REQ.fullmatch(rid) else ""


def router(get_services) -> APIRouter:
    api = APIRouter(prefix="/v2")

    def svc() -> Services | None:
        return get_services()

    def principal(request: Request) -> Principal | None:
        services = svc()
        header = request.headers.get("authorization", "")
        if services is None or not header.lower().startswith("bearer "):
            return None
        return services.principals.resolve(header[7:].strip())

    def operator(request: Request) -> str | None:
        services = svc()
        if services is None:
            return None
        return services.operators.resolve(request.headers.get("x-eg-operator", ""))

    from .v2_keys import router as keys_router

    api.include_router(keys_router(svc, principal, operator))

    # -- operator sign-in (emailed code only) ------------------------------------------
    @api.post("/operator/login")
    def operator_login(body: dict) -> JSONResponse:
        services = svc()
        if services is None:
            return _fail(503, "key store not configured")
        email = body.get("email")
        if not isinstance(email, str):
            return _fail(400, "invalid payload")
        try:
            outcome = services.operators.request_code(email)
        except MailError:
            return _fail(503, "could not send the code")
        services.audit(f"operator:{email.strip().lower()[:60]}", "login-code", None, outcome)
        return JSONResponse(
            {"status": "if that address is an operator, a 6-digit code is on its way"},
            status_code=202,
        )

    @api.post("/operator/verify")
    def operator_verify(body: dict) -> JSONResponse:
        services = svc()
        if services is None:
            return _fail(503, "key store not configured")
        email, code = body.get("email"), body.get("code")
        if not isinstance(email, str) or not isinstance(code, str):
            return _fail(400, "invalid payload")
        result = services.operators.verify(email, code)
        services.audit(f"operator:{email.strip().lower()[:60]}", "login-verify", None,
                       "ok" if result else "denied")
        if result is None:
            return _fail(401, "invalid or expired code")
        token, expires = result
        return JSONResponse({"operator_session": token, "expires_unix": int(expires)})

    @api.post("/operator/logout")
    def operator_logout(request: Request) -> JSONResponse:
        services = svc()
        if services is not None:
            services.operators.logout(request.headers.get("x-eg-operator", ""))
        return JSONResponse({"signed_out": True})

    # -- app credentials (operator only) ---------------------------------------------
    @api.post("/admin/principals")
    def issue_principal(request: Request, body: dict) -> JSONResponse:
        who = operator(request)
        services = svc()
        if who is None or services is None:
            return _fail(401, "operator sign-in required")
        name, prefixes, ops = body.get("name"), body.get("key_prefixes"), body.get("ops")
        if not isinstance(name, str) or not isinstance(prefixes, list) or (
            ops is not None and not isinstance(ops, list)
        ):
            return _fail(400, "invalid payload")
        try:
            token, record = services.principals.issue(name, prefixes, ops)
        except FileExistsError:
            return _fail(409, "principal name already exists")
        except ValueError as exc:
            return _fail(400, str(exc))
        services.audit(f"operator:{who}", "principal-issue", None, record.name, request_id(request))
        return JSONResponse({**record.public(), "token": token}, status_code=201)

    @api.get("/admin/principals")
    def list_principals(request: Request) -> JSONResponse:
        services = svc()
        if operator(request) is None or services is None:
            return _fail(401, "operator sign-in required")
        return JSONResponse({"principals": services.principals.list()})

    @api.post("/admin/principals/{pid}/disable")
    def disable_principal(request: Request, pid: str) -> JSONResponse:
        who = operator(request)
        services = svc()
        if who is None or services is None:
            return _fail(401, "operator sign-in required")
        try:
            record = services.principals.disable(pid)
        except LookupError:
            return _fail(404, "not found")
        services.audit(f"operator:{who}", "principal-disable", None, record.name, request_id(request))
        return JSONResponse(record.public())

    @api.get("/whoami")
    def whoami(request: Request) -> JSONResponse:
        p = principal(request)
        if p is not None:
            return JSONResponse({"kind": "service", **p.public()})
        who = operator(request)
        if who is not None:
            return JSONResponse({"kind": "operator", "email": who})
        return _fail(401, "credentials required")

    @api.get("/openapi.json", include_in_schema=False)
    def openapi_doc(request: Request) -> JSONResponse:
        # Served to authenticated callers only; the committed copy is api/openapi/.
        if principal(request) is None and operator(request) is None:
            return _fail(401, "credentials required")
        from .openapi import v2_schema

        return JSONResponse(v2_schema())

    return api
