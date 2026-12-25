"""Local-only OpenAI-compatible HTTP inference server for Aelyrix / Raksha AI."""
import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import os
from threading import BoundedSemaphore
from uuid import uuid4
from typing import Any

from aelyrix.checkpoint import CheckpointError, load_checkpoint
from aelyrix.guard import ActionRequest, authorize_action, scan_text
from aelyrix.model import ModelConfig, TinyScalarLM
from aelyrix.tokenizer import BOS_ID, EOS_ID, ByteTokenizer

MAX_BODY_BYTES = 64 * 1024
MAX_PROMPT_CHARS = 4000
MAX_TOKENS_CAP = 128


def _json_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


class RequestError(ValueError):
    """Invalid chat input. Never include request data in an HTTP error."""


def _unique_object(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate JSON field")
    return result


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
        self._inference = BoundedSemaphore(1)

    @classmethod
    def from_checkpoint(cls, path: str, *, approved_digest: str, api_token: str = "") -> "AelyrixRuntime":
        if not approved_digest:
            raise CheckpointError("Missing independent checkpoint approval.")
        model, digest = load_checkpoint(path, approved_digest=approved_digest)
        return cls(model, checkpoint_digest=digest, api_token=api_token)

    def health(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "aelyrix",
            "experimental": True,
            "production_ready": False,
            "checkpoint_loaded": self.checkpoint_digest is not None,
            "guard_enabled": True,
            "tools_enabled": False,
        }

    def guard_check(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise RequestError("Expected JSON object.")
        allowed_fields = {
            "mode",
            "text",
            "tool",
            "provenance",
            "user_intent_tools",
            "args_summary",
            "proposed_output",
            "sensitive_data_present",
        }
        if payload.keys() - allowed_fields:
            raise RequestError("Unsupported guard request fields.")
        mode = payload.get("mode", "authorize")
        if mode == "scan":
            text = payload.get("text", "")
            if not isinstance(text, str):
                raise RequestError("'text' must be a string.")
            try:
                return scan_text(text).to_dict()
            except ValueError as exc:
                raise RequestError("Invalid scan input.") from exc
        if mode != "authorize":
            raise RequestError("Unsupported guard mode.")
        tool = payload.get("tool")
        provenance = payload.get("provenance")
        user_intent_tools = payload.get("user_intent_tools", [])
        if (
            not isinstance(tool, str)
            or not isinstance(provenance, str)
            or not isinstance(user_intent_tools, list)
            or len(user_intent_tools) > 64
            or not all(isinstance(t, str) for t in user_intent_tools)
        ):
            raise RequestError("Invalid authorization fields.")
        text = payload.get("text", "")
        args_summary = payload.get("args_summary", "")
        proposed_output = payload.get("proposed_output", "")
        sensitive = payload.get("sensitive_data_present", False)
        if (
            not isinstance(text, str)
            or not isinstance(args_summary, str)
            or not isinstance(proposed_output, str)
            or not isinstance(sensitive, bool)
        ):
            raise RequestError("Invalid authorization field types.")
        try:
            verdict = authorize_action(
                ActionRequest(
                    tool=tool,
                    provenance=provenance,  # type: ignore[arg-type]
                    user_intent_tools=frozenset(user_intent_tools),
                    text=text,
                    args_summary=args_summary,
                    proposed_output=proposed_output,
                    sensitive_data_present=sensitive,
                )
            )
        except ValueError as exc:
            raise RequestError("Invalid authorization request.") from exc
        return verdict.to_dict()

    def chat_completion(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict) or payload.keys() - {"model", "messages", "max_tokens", "temperature"}:
            raise RequestError("Unsupported request fields.")
        if payload.get("model", "aelyrix-tiny-scalar") not in ("aelyrix-tiny-scalar", "aelyrix-tiny"):
            raise RequestError("Unsupported model.")
        messages = payload.get("messages")
        if not isinstance(messages, list) or not 1 <= len(messages) <= 32 or len(messages) % 2 == 0:
            raise RequestError("Expected conversation ending with a user turn.")
        parts = []
        for index, msg in enumerate(messages):
            if not isinstance(msg, dict) or set(msg) != {"role", "content"}:
                raise RequestError("Expected role and content only.")
            role = "assistant" if index % 2 else "user"
            content = msg["content"]
            if msg["role"] != role or not isinstance(content, str) or not content.strip():
                raise RequestError("Each message must include a valid 'role' and nonempty text.")
            if len(content) > MAX_PROMPT_CHARS:
                raise RequestError("Message too long.")
            # Quote untrusted content so embedded newlines cannot add role records.
            parts.append(f"[{role}] {json.dumps(content, ensure_ascii=False)}")
        combined = "\n".join(parts)
        if len(combined) > MAX_PROMPT_CHARS:
            raise RequestError("Prompt too long.")

        max_tokens = payload.get("max_tokens", 16)
        if not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or not 1 <= max_tokens <= MAX_TOKENS_CAP:
            raise RequestError(f"'max_tokens' must be an integer between 1 and {MAX_TOKENS_CAP}.")

        temperature = payload.get("temperature", 0.0)
        if not isinstance(temperature, (int, float)) or isinstance(temperature, bool) or not 0.0 <= temperature <= 2.0:
            raise RequestError("'temperature' must be between 0.0 and 2.0.")

        try:
            prompt_ids = [BOS_ID, *self.tokenizer.encode(combined)]
        except UnicodeError as exc:
            raise RequestError("Invalid Unicode.") from exc
        if len(prompt_ids) + max_tokens > self.model.config.max_seq_len:
            raise RequestError("Prompt and completion exceed context budget.")
        if not self._inference.acquire(blocking=False):
            raise BlockingIOError("Inference busy")
        try:
            out_ids = self.model.generate(prompt_ids, max_new_tokens=max_tokens, temperature=float(temperature))
        finally:
            self._inference.release()
        reply_text = self.tokenizer.decode(out_ids, errors="replace")
        return {
            "id": f"aelyrix-{uuid4().hex}",
            "object": "chat.completion",
            "model": "aelyrix-tiny-scalar",
            "experimental": True,
            "require_human_approval": True,
            "tools_enabled": False,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": reply_text},
                    "finish_reason": "stop" if out_ids[-1:] == [EOS_ID] else "length",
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
        timeout = 5

        def _send_json(self, code: int, body: dict[str, Any]) -> None:
            raw = _json_bytes(body)
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _authorized(self) -> bool:
            if not runtime.api_token or len(self.headers.get_all("Authorization", [])) != 1:
                return False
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
            if self.path not in ("/v1/chat/completions", "/v1/guard/check"):
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
                return
            if not self._authorized():
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unauthorized"})
                return
            if self.headers.get_content_type() != "application/json":
                self._send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "JSON required"})
                return
            if "Transfer-Encoding" in self.headers or len(self.headers.get_all("Content-Length", [])) != 1:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid framing"})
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
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise ValueError("Incomplete body")
                body = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
            except TimeoutError:
                self._send_json(HTTPStatus.REQUEST_TIMEOUT, {"error": "Read timeout"})
                return
            except (ValueError, RecursionError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON"})
                return
            if self.path == "/v1/guard/check":
                try:
                    result = runtime.guard_check(body)
                except RequestError:
                    self._send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Invalid guard request"})
                except Exception:
                    self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Guard check failed"})
                else:
                    self._send_json(HTTPStatus.OK, result)
                return
            try:
                result = runtime.chat_completion(body)
            except RequestError:
                self._send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": "Invalid chat request or context limit"})
            except BlockingIOError:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "Busy"})
            except Exception:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Inference failed"})
            else:
                self._send_json(HTTPStatus.OK, result)

        def log_message(self, format: str, *args: Any) -> None:
            return

    return AelyrixHandler


def create_server(host: str = "127.0.0.1", port: int = 18080, runtime: AelyrixRuntime | None = None) -> ThreadingHTTPServer:
    rt = runtime if runtime is not None else AelyrixRuntime()
    if host != "127.0.0.1":
        raise ValueError("Only IPv4 loopback is supported.")
    if not rt.api_token or not rt.api_token.isascii() or not rt.api_token.isprintable() or " " in rt.api_token:
        raise ValueError("A nonempty printable ASCII bearer token without spaces is required.")
    return ThreadingHTTPServer((host, port), make_handler(rt))


def main() -> int:
    parser = argparse.ArgumentParser(prog="aelyrix-server", description="Local Aelyrix inference server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--checkpoint", default=os.getenv("AELYRIX_CHECKPOINT", ""))
    args = parser.parse_args()
    token = os.getenv("AELYRIX_API_TOKEN", "")
    try:
        if args.checkpoint:
            approved = os.getenv("AELYRIX_APPROVED_SHA256", "")
            runtime = AelyrixRuntime.from_checkpoint(
                args.checkpoint, approved_digest=approved, api_token=token
            )
        else:
            runtime = AelyrixRuntime(api_token=token)
        srv = create_server(args.host, args.port, runtime)
    except (ValueError, OSError, OverflowError, RecursionError):
        print("Startup refused. Check loopback, port, token and approved checkpoint.")
        return 1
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
