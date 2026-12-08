"""High-speed JSON serialization shim (orjson -> ujson -> stdlib json)."""

from __future__ import annotations

import json
from typing import Any

try:
    import orjson  # type: ignore

    BACKEND = "orjson"

    def dumps(obj: Any, *, indent: bool = False) -> str:
        option = orjson.OPT_INDENT_2 if indent else 0
        return orjson.dumps(obj, option=option, default=str).decode("utf-8")

    def dumps_bytes(obj: Any) -> bytes:
        return orjson.dumps(obj, default=str)

    def loads(data: str | bytes) -> Any:
        return orjson.loads(data)

except ImportError:
    try:
        import ujson  # type: ignore

        BACKEND = "ujson"

        def dumps(obj: Any, *, indent: bool = False) -> str:
            return ujson.dumps(obj, indent=2 if indent else 0, ensure_ascii=False)

        def dumps_bytes(obj: Any) -> bytes:
            return dumps(obj, indent=False).encode("utf-8")

        def loads(data: str | bytes) -> Any:
            if isinstance(data, bytes):
                data = data.decode("utf-8", errors="replace")
            return ujson.loads(data)

    except ImportError:
        BACKEND = "stdlib-json"

        def dumps(obj: Any, *, indent: bool = False) -> str:
            if indent:
                return json.dumps(obj, indent=2, ensure_ascii=False, default=str)
            return json.dumps(
                obj,
                separators=(",", ":"),
                ensure_ascii=False,
                default=str,
            )

        def dumps_bytes(obj: Any) -> bytes:
            return dumps(obj, indent=False).encode("utf-8")

        def loads(data: str | bytes) -> Any:
            if isinstance(data, bytes):
                data = data.decode("utf-8", errors="replace")
            return json.loads(data)


def to_dict(model: Any) -> Any:
    """Convert a Pydantic v1 or v2 BaseModel (or nested structure) to plain dicts."""
    if hasattr(model, "model_dump"):
        return model.model_dump()
    if hasattr(model, "dict"):
        return model.dict()
    if isinstance(model, list):
        return [to_dict(item) for item in model]
    if isinstance(model, dict):
        return {k: to_dict(v) for k, v in model.items()}
    return model
