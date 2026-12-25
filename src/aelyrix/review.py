"""Interactive local review for a trusted caller. No execution or network access."""
import json
import secrets
import sys


def review_for_handoff(text: str) -> str:
    """Return the exact reviewed text once or refuse. Never call from HTTP workers."""
    if type(text) is not str or not text.strip() or len(text) > 512:
        raise ValueError("Expected short nonempty plain text.")
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise PermissionError("Interactive review required.")
    code = secrets.token_hex(4)
    # Escape terminal controls, bidi overrides and line breaks before display.
    print("Untrusted local draft (JSON escaped)", json.dumps(text, ensure_ascii=True))
    try:
        answer = input(f"Type {code} to accept this exact text for manual review only, Enter to deny: ")
    except EOFError:
        answer = ""
    if answer != code:
        raise PermissionError("Handoff declined.")
    return text
