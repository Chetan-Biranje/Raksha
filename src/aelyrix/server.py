"""Local-only OpenAI-compatible HTTP inference server for Aelyrix / Raksha AI."""
import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import os
from typing import Any

from aelyrix.checkpoint import CheckpointError, load_checkpoint
from aelyrix.model import ModelConfig, TinyScalarLM
from aelyrix.tokenizer import BOS_ID, ByteTokenizer

MAX_BODY_BYTES = 64 * 1024
MAX_PROMPT_CHARS = 4000
MAX_TOKENS_CAP = 128


def _json_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


class AelyrixRuntime:
    """In-memory runtime wrapping tokenizer, scalar baseline model, and checkpoint state."""

    def __init__(
        self,
        model: TinyScalarLM | None = None,
        *,
        checkpoint_digest: str | None = None,
        api_token: str = "",
    ) -> None:
        self.tokenizer = ByteTokenizer()
        self.model = model if model is not None else TinyScalarLM(ModelConfig(), seed=42)
        self.checkpoint_digest = checkpoint_digest
        self.api_token = api_token

    @classmethod
    def from_checkpoint(cls, path: str, *, api_token: str = "") -> "AelyrixRuntime":
        model, digest = load_checkpoint(path)
        return cls(model, checkpoint_digest=digest, api_token=api_token)

    def health(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "aelyrix",
            "experimental": True,
            "production_ready": False,
            "checkpoint_loaded": self.checkpoint_digest is not None,
            "checkpoint_sha256": self.checkpoint_digest,
            "model": self.model.metadata(),
        }

    def chat_completion(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ValueError("Request body must be a JSON object.")
        messages = payload.get("messages")
        if not isinstance(messages, list) or not messages:
            raise ValueError("'messages' must be a non-empty list.")
        parts: list[str] = []
        for msg in messages:
            if not isinstance(msg, dict):
                raise ValueError("Each message must be a JSON object.")
            role = msg.get("role")
            content = msg.get("content")
            if (not isinstance(role, str) or role not in {"system", "user", "assistant"}
                    or not isinstance(content, str)):
                raise ValueError("Each message must include a valid 'role' and string 'content'.")
            parts.append(f"[{role}] {content}")
        combined = "\n".join(parts)
        if len(combined) > MAX_PROMPT_CHARS:
            raise ValueError(f"Combined prompt exceeds {MAX_PROMPT_CHARS} characters.")

        max_tokens = payload.get("max_tokens", 16)
        if not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or not 1 <= max_tokens <= MAX_TOKENS_CAP:
            raise ValueError(f"'max_tokens' must be an integer between 1 and {MAX_TOKENS_CAP}.")

        temperature = payload.get("temperature", 0.0)
        if not isinstance(temperature, (int, float)) or isinstance(temperature, bool) or not 0.0 <= temperature <= 2.0:
            raise ValueError("'temperature' must be between 0.0 and 2.0.")

        prompt_ids = [BOS_ID, *self.tokenizer.encode(combined)]
        out_ids = self.model.generate(prompt_ids, max_new_tokens=max_tokens, temperature=float(temperature))
        reply_text = self.tokenizer.decode(out_ids, skip_special_tokens=True)
        model_name = payload.get("model") if isinstance(payload.get("model"), str) else "aelyrix-tiny-scalar"
        return {
            "id": "aelyrix-local-0",
            "object": "chat.completion",
            "model": model_name,
            "experimental": True,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": reply_text},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": len(prompt_ids),
                "completion_tokens": len(out_ids),
                "total_tokens": len(prompt_ids) + len(out_ids),
            },
        }


def make_handler(runtime: AelyrixRuntime):
    class AelyrixHandler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, body: dict[str, Any]) -> None:
            raw = _json_bytes(body)
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _authorized(self) -> bool:
            if not runtime.api_token:
                return True
            header = self.headers.get("Authorization", "")
            prefix = "Bearer "
            if not header.startswith(prefix):
                return False
            supplied = header[len(prefix) :].strip()
            return hmac.compare_digest(supplied.encode("utf-8"), runtime.api_token.encode("utf-8"))

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(HTTPStatus.OK, runtime.health())
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:
            if self.path != "/v1/chat/completions":
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            if not self._authorized():
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
                return
            if length <= 0 or length > MAX_BODY_BYTES:
                self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE if length > MAX_BODY_BYTES else HTTPStatus.BAD_REQUEST,
                                {"error": f"Payload size must be between 1 and {MAX_BODY_BYTES} bytes."})
                return
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                result = runtime.chat_completion(body)
                self._send_json(HTTPStatus.OK, result)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                self._send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(exc)})

        def log_message(self, format: str, *args: Any) -> None:
            return

    return AelyrixHandler


def create_server(host: str = "127.0.0.1", port: int = 18080, runtime: AelyrixRuntime | None = None) -> ThreadingHTTPServer:
    rt = runtime if runtime is not None else AelyrixRuntime()
    return ThreadingHTTPServer((host, port), make_handler(rt))


def main() -> int:
    parser = argparse.ArgumentParser(prog="aelyrix-server", description="Local Aelyrix inference server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--checkpoint", default=os.getenv("AELYRIX_CHECKPOINT", ""))
    args = parser.parse_args()
    token = os.getenv("AELYRIX_API_TOKEN", "")
    try:
        runtime = AelyrixRuntime.from_checkpoint(args.checkpoint, api_token=token) if args.checkpoint else AelyrixRuntime(api_token=token)
    except CheckpointError as exc:
        print(f"Refusing to start with invalid checkpoint: {exc}")
        return 1
    srv = create_server(args.host, args.port, runtime)
    print(f"Aelyrix experimental server listening on http://{args.host}:{args.port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
