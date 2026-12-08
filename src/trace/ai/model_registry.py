"""Tier 1 Behavioral ML sideloading & ONNX inference registry."""

from __future__ import annotations

import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from trace import fast_json
from trace.analysis.static_analyzer import compute_hashes


class ModelRegistry:
    def __init__(self, models_dir: Path) -> None:
        self.models_dir = models_dir
        self.index_path = models_dir / "models_index.json"

    def install(self, model_path: Path) -> Dict[str, Any]:
        model_path = model_path.resolve()
        if not model_path.exists() or model_path.suffix.lower() != ".onnx":
            raise ValueError(f"Expected an existing .onnx model file, got: {model_path}")

        self.models_dir.mkdir(parents=True, exist_ok=True)
        sha256, _, _, size = compute_hashes(model_path)
        dest = self.models_dir / model_path.name
        shutil.copy2(model_path, dest)

        idx = self._read_index()
        entry = {
            "model_name": model_path.name,
            "path": str(dest),
            "sha256": sha256,
            "size_bytes": size,
            "installed_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        idx[model_path.name] = entry
        self.index_path.write_text(fast_json.dumps(idx, indent=True), encoding="utf-8")
        return entry

    def list_models(self) -> List[Dict[str, Any]]:
        return list(self._read_index().values())

    def verify(self, model_name: str) -> Optional[Dict[str, Any]]:
        idx = self._read_index()
        entry = idx.get(model_name)
        if not entry:
            return None
        p = Path(entry["path"])
        if not p.exists():
            return {**entry, "verified": False, "reason": "File missing"}
        current_sha, _, _, _ = compute_hashes(p)
        ok = current_sha == entry["sha256"]
        return {**entry, "verified": ok, "current_sha256": current_sha}

    def score(self, model_name_or_path: str, features: Dict[str, float]) -> Dict[str, Any]:
        candidate = Path(model_name_or_path)
        if candidate.exists():
            model_path = candidate.resolve()
            sha256, _, _, _ = compute_hashes(model_path)
        else:
            info = self.verify(model_name_or_path)
            if not info or not info.get("verified"):
                raise ValueError(f"Model '{model_name_or_path}' not found or failed SHA-256 verification")
            model_path = Path(info["path"])
            sha256 = info["sha256"]

        try:
            import numpy as np  # type: ignore
            import onnxruntime as ort  # type: ignore

            sess = ort.InferenceSession(str(model_path), providers=["CPUExecutionProvider"])
            input_name = sess.get_inputs()[0].name
            vec = np.array([[float(v) for v in features.values()]], dtype=np.float32)
            outputs = sess.run(None, {input_name: vec})
            score_val = float(outputs[0][0]) if outputs else 0.0
            return {
                "model_name": model_path.name,
                "model_sha256": sha256,
                "status": "scored",
                "score_summary": f"ONNX output={score_val:.4f}",
            }
        except ImportError:
            return {
                "model_name": model_path.name,
                "model_sha256": sha256,
                "status": "onnxruntime_not_installed",
                "score_summary": "Model SHA-256 verified; install 'onnxruntime' + 'numpy' for CPU inference",
            }

    def _read_index(self) -> Dict[str, Any]:
        if not self.index_path.exists():
            return {}
        try:
            data = fast_json.loads(self.index_path.read_text(encoding="utf-8", errors="replace"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}
