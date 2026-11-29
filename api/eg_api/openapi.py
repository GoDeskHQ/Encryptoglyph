"""OpenAPI document for ``/v2`` (EG-03). Never served publicly.

Regenerate the committed copy with ``python -m eg_api.openapi > openapi/encryptoglyph-v2.json``.
"""

from __future__ import annotations

import json

from fastapi import FastAPI


def v2_schema() -> dict:
    from .http import locate_version
    from .updater import read_version
    from .v2 import router

    app = FastAPI(
        title="Encryptoglyph service API",
        version=read_version(locate_version()),
        description=(
            "Internal-only key service. Apps authenticate with `Authorization: Bearer egs_...` "
            "(one scoped principal per app); operators with `X-EG-Operator` from the "
            "emailed-code login (never TOTP). Tenant and purpose come from the named key and are "
            "bound into every envelope's AAD."
        ),
    )
    app.include_router(router(lambda: None))
    doc = app.openapi()
    doc["components"] = doc.get("components", {})
    doc["components"]["securitySchemes"] = {
        "service": {"type": "http", "scheme": "bearer", "bearerFormat": "egs_<id>_<secret>"},
        "operator": {"type": "apiKey", "in": "header", "name": "X-EG-Operator"},
    }
    doc["security"] = [{"service": []}, {"operator": []}]
    return doc


if __name__ == "__main__":
    print(json.dumps(v2_schema(), indent=2, sort_keys=True))
