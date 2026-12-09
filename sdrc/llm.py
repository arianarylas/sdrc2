"""Gemini client: one place for model choice, caching, token logging and retries.

Budget discipline from the assignment:
  * Flash-tier model, low temperature (0.1)
  * every response cached to disk, keyed by a hash of model + prompt + schema + temperature
  * prompt / completion / thinking token counts logged for every call (cached calls too,
    marked "cached": true, so the log shows both real spend and per-run usage)

Authentication (google-genai SDK reads these):
  Vertex AI:  GOOGLE_GENAI_USE_VERTEXAI=True, GOOGLE_CLOUD_PROJECT=<id>, GOOGLE_CLOUD_LOCATION=global
              (after `gcloud auth application-default login`)
  API key:    GEMINI_API_KEY=<key>   (Google AI Studio)

Model: SDRC_MODEL, else the model saved by `python -m sdrc llm-check`, else DEFAULT_MODEL.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
import pathlib
import sys
import time
from dataclasses import asdict, dataclass, field
from typing import Callable, Optional

ROOT = pathlib.Path(__file__).resolve().parent.parent
CACHE_DIR = pathlib.Path(os.getenv("SDRC_CACHE_DIR", ROOT / ".sdrc_cache"))
TOKEN_LOG = pathlib.Path(os.getenv("SDRC_TOKEN_LOG", ROOT / "results" / "token_log.jsonl"))
MODEL_FILE = ROOT / ".sdrc_model"
DEFAULT_MODEL = "gemini-2.5-flash"
# Tried in order by `llm-check`; the first one the account can call is saved to .sdrc_model.
CANDIDATE_MODELS = ["gemini-3.7-flash", "gemini-3.5-flash", "gemini-3-flash", "gemini-2.5-flash"]
TEMPERATURE = 0.1
MAX_OUTPUT_TOKENS = 8192
REQUEST_TIMEOUT_S = int(os.getenv("SDRC_TIMEOUT_S", "120"))   # one HTTP request, then retry
# Keep "thinking" short: rules are small, and long thinking costs time and tokens.
THINKING = os.getenv("SDRC_THINKING", "low")                  # low | off | default


class CacheMiss(Exception):
    """Raised in offline mode when a response is not in the cache."""


def default_model() -> str:
    if os.getenv("SDRC_MODEL"):
        return os.environ["SDRC_MODEL"]
    if MODEL_FILE.exists():
        return MODEL_FILE.read_text().strip()
    return DEFAULT_MODEL


@dataclass
class LLMResult:
    text: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    thinking_tokens: int = 0
    total_tokens: int = 0
    cached: bool = False
    latency_s: float = 0.0
    cache_key: str = ""


def _hash(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


@dataclass
class LLM:
    """Cached, logged access to a model.

    `backend` does the actual call: (model, system, turns, schema, temperature) -> LLMResult.
    The default backend is Gemini via google-genai; tests and dry runs pass a stub.
    `offline=True` never calls the backend: cache hits only (reproduce a past run for free).
    """
    model: str = field(default_factory=default_model)
    temperature: float = TEMPERATURE
    backend: Optional[Callable] = None
    offline: bool = False
    cache_dir: pathlib.Path = CACHE_DIR
    token_log: pathlib.Path = TOKEN_LOG
    run_tag: str = ""

    def generate(self, system: str, turns: list[dict], schema: Optional[dict] = None,
                 tag: str = "") -> LLMResult:
        """turns: [{"role": "user"|"model", "text": "..."}]; schema: Gemini response_schema or None."""
        key = _hash({"model": self.model, "temperature": self.temperature, "system": system,
                     "turns": turns, "schema": _hash(schema) if schema else None})
        path = self.cache_dir / f"{key}.json"
        if path.exists():
            res = LLMResult(**json.loads(path.read_text()))
            res.cached = True
        else:
            if self.offline:
                raise CacheMiss(key)
            backend = self.backend or gemini_backend
            t0 = time.time()
            if self.backend is None:
                print(f"  ... asking {self.model} ({tag or 'request'})", end="", flush=True, file=sys.stderr)
            res = backend(self.model, system, turns, schema, self.temperature)
            res.latency_s = round(time.time() - t0, 3)
            if self.backend is None:
                print(f" {res.latency_s:.0f} s", file=sys.stderr)
            res.cache_key = key
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(asdict(res), indent=2))
            res.cached = False
        res.cache_key = key
        self._log(res, tag)
        return res

    def _log(self, res: LLMResult, tag: str) -> None:
        self.token_log.parent.mkdir(parents=True, exist_ok=True)
        rec = {"time": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
               "run": self.run_tag, "tag": tag, "model": res.model, "cached": res.cached,
               "input_tokens": res.input_tokens, "output_tokens": res.output_tokens,
               "thinking_tokens": res.thinking_tokens, "total_tokens": res.total_tokens,
               "latency_s": res.latency_s, "cache_key": res.cache_key[:16]}
        with open(self.token_log, "a") as f:
            f.write(json.dumps(rec) + "\n")


# ---------------------------------------------------------------- Gemini backend
_CLIENT = None


def _client():
    global _CLIENT
    if _CLIENT is None:
        try:
            from google import genai
        except ImportError as e:  # pragma: no cover
            raise SystemExit("google-genai is not installed: pip install -r requirements.txt") from e
        from google.genai import types
        http = types.HttpOptions(timeout=REQUEST_TIMEOUT_S * 1000)
        use_vertex = os.getenv("GOOGLE_GENAI_USE_VERTEXAI", "").lower() in ("1", "true", "yes")
        if use_vertex:
            _CLIENT = genai.Client(vertexai=True,
                                   project=os.getenv("GOOGLE_CLOUD_PROJECT"),
                                   location=os.getenv("GOOGLE_CLOUD_LOCATION", "global"), http_options=http)
        elif os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY"):
            _CLIENT = genai.Client(api_key=os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY"),
                                   http_options=http)
        else:
            raise SystemExit("No Gemini credentials. Set GEMINI_API_KEY, or GOOGLE_GENAI_USE_VERTEXAI=True "
                             "with GOOGLE_CLOUD_PROJECT (see README, 'Running Gemini').")
    return _CLIENT


def _is_transient(err: Exception) -> bool:
    s = str(err)
    return any(k in s for k in ("429", "RESOURCE_EXHAUSTED", "503", "UNAVAILABLE", "500", "INTERNAL",
                                "DEADLINE", "timed out", "Timeout", "ReadTimeout"))


def gemini_backend(model: str, system: str, turns: list[dict], schema: Optional[dict],
                   temperature: float) -> LLMResult:
    client = _client()  # clear message if the SDK or credentials are missing
    from google.genai import types
    cfg = dict(temperature=temperature, system_instruction=system, max_output_tokens=MAX_OUTPUT_TOKENS)
    if schema is not None:
        cfg.update(response_mime_type="application/json", response_schema=schema)
    thinking = _thinking_config(model) if THINKING != "default" else None
    if thinking is not None:
        cfg["thinking_config"] = thinking
    contents = [types.Content(role=t["role"], parts=[types.Part(text=t["text"])]) for t in turns]
    delay = 5.0  # free-tier keys hit per-minute limits; back off 5, 10, 20, 40, 80 s
    for attempt in range(6):
        try:
            resp = client.models.generate_content(
                model=model, contents=contents, config=types.GenerateContentConfig(**cfg))
            break
        except Exception as e:  # noqa: BLE001  (SDK raises several error types)
            if "thinking" in str(e).lower() and "thinking_config" in cfg:
                cfg.pop("thinking_config")      # this model doesn't take our thinking setting
                continue
            if attempt == 5 or not _is_transient(e):
                raise
            print(f" [busy: {str(e)[:60]}... retrying in {delay:.0f} s]", end="", flush=True, file=sys.stderr)
            time.sleep(delay)
            delay *= 2
    u = resp.usage_metadata
    return LLMResult(text=resp.text or "", model=model,
                     input_tokens=getattr(u, "prompt_token_count", 0) or 0,
                     output_tokens=getattr(u, "candidates_token_count", 0) or 0,
                     thinking_tokens=getattr(u, "thoughts_token_count", 0) or 0,
                     total_tokens=getattr(u, "total_token_count", 0) or 0)


def _thinking_config(model: str):
    """Low thinking for Gemini 3.x (thinking_level) and 2.5 (thinking_budget); None if unsupported."""
    from google.genai import types
    try:
        if model.startswith("gemini-2.5"):
            return types.ThinkingConfig(thinking_budget=0 if THINKING == "off" else 512)
        if model.startswith("gemini-3"):
            return types.ThinkingConfig(thinking_level="MINIMAL" if THINKING == "off" else "LOW")
    except Exception:  # noqa: BLE001  older SDKs lack these fields
        return None
    return None


def check_models(candidates=None) -> Optional[str]:
    """Find a Flash model this account can call; save it to .sdrc_model. Returns the model or None."""
    for m in ([os.environ["SDRC_MODEL"]] if os.getenv("SDRC_MODEL") else []) + (candidates or CANDIDATE_MODELS):
        try:
            r = gemini_backend(m, "Reply with the single word OK.", [{"role": "user", "text": "ping"}],
                               None, 0.0)
            print(f"  {m}: OK ({r.total_tokens} tokens) -> {r.text.strip()[:20]!r}")
            MODEL_FILE.write_text(m)
            return m
        except SystemExit:
            raise
        except Exception as e:  # noqa: BLE001
            print(f"  {m}: not available ({str(e).splitlines()[0][:100]})")
    return None
