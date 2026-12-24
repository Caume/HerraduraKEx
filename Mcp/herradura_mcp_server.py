#!/usr/bin/env python3
"""Herradura MCP server (TODO #134) -- exposes the suite's Python CLI
(src/python/herradura_cli.py) as MCP tools over stdio, so an agent can drive
genpkey/pkey/kex/enc/dec/sign/verify/dgst without shelling out itself.

No external dependencies (no `mcp` SDK, no pip package) -- consistent with
this project's zero-dependency convention everywhere else (see CLAUDE.md).
This is a minimal, from-scratch implementation of the MCP stdio transport:
newline-delimited JSON-RPC 2.0 messages on stdin/stdout, implementing just
the methods a tool-calling client needs (initialize, tools/list, tools/call,
ping) -- not the full spec (no resources, prompts, sampling, roots).

── Trust model (read before wiring this into an agent) ─────────────────────

  1. Every tool operates ONLY on file paths the caller explicitly supplies
     in that call's arguments. The server has no default key directory, no
     implicit "last generated key", and no state carried between calls.
     The CLI runs with stdin=/dev/null, and an input path of `-` (or any
     value starting with `-`) is refused by name (TODO #463): this server's
     stdin is the JSON-RPC stream, which a child reading `--in -` used to
     consume.  `out: "-"` stays allowed (claim 3).
  2. genpkey/kex/sign/enc DO write files (that's the point), but only to the
     exact --out path given -- never silently, never to a server-chosen
     location.
  3. Private-key file *contents* are never echoed back in a tool's text
     response. Responses report success/failure, the CLI's stdout/stderr,
     and the output path. If an agent needs to inspect key material, that's
     a deliberate separate step outside this server (e.g. its own file-read
     tool), not something this server does for you. This holds because
     tool_pkey hard-codes --pubout: the CLI can print a private scalar
     (`pkey --text`), and no tool here exposes that path.
     NOT "never file bytes", which is what this said until TODO #287:
     `out: "-"` sends a tool's output to stdout, and responses carry stdout,
     so `dgst` returns a hex digest that way by design and `dec` returns
     PLAINTEXT. The caller chose it; it is pinned by test_server.py so it
     stays a choice.
  4. This server performs no network I/O and does not "phone home". Every
     tool call is exactly one local subprocess invocation of
     src/python/herradura_cli.py, already shipped and tested in this repo --
     no new cryptographic code lives here.
  5. This server adds no sandboxing beyond what the OS/agent harness already
     provides. Run it with the same file-system permissions you'd trust the
     CLI itself with, and treat "the agent can call genpkey/sign/dec" as
     equivalent in blast radius to "the agent can run this CLI directly" --
     because that's exactly what it does.

Usage:
    python3 Mcp/herradura_mcp_server.py
(reads JSON-RPC requests from stdin, one per line, writes responses to
stdout, one per line; logs go to stderr so they never corrupt the stdio
transport.)
"""
import json
import subprocess
import sys
import os

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HERRADURA_PY = os.path.join(REPO, "src", "python", "herradura_cli.py")
PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "herradura-mcp"
SERVER_VERSION = "1.0.0"
SUBPROCESS_TIMEOUT = 30


def log(msg):
    print(f"[herradura-mcp] {msg}", file=sys.stderr, flush=True)


# ── CLI invocation ──────────────────────────────────────────────────────────

def run_cli(args):
    """Run `python3 src/python/herradura_cli.py <args>`, return
    (ok: bool, stdout: str, stderr: str, returncode: int)."""
    cmd = [sys.executable, HERRADURA_PY] + args
    try:
        # stdin=DEVNULL (TODO #463): this server's own stdin IS the JSON-RPC
        # stream.  An inherited stdin let a child that reads it (`--in -`)
        # consume the agent's NEXT requests as its input.
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=SUBPROCESS_TIMEOUT)
    except subprocess.TimeoutExpired:
        return False, "", f"timed out after {SUBPROCESS_TIMEOUT}s", -1
    return proc.returncode == 0, proc.stdout, proc.stderr, proc.returncode


# Arguments that name a file the CLI READS.  `out` is the only output path.
# `ring`, and `pubkey` for hpks-t, are comma-separated lists of paths.
INPUT_PATH_ARGS = ("in", "key", "pubkey", "our", "their", "sig", "ring")
LIST_PATH_ARGS = ("pubkey", "ring")


def path_argument_error(key, value):
    """TODO #463.  `-` means stdin to the CLI, and this server's stdin is the
    JSON-RPC stream: the child gets /dev/null (run_cli), so an input `-` would
    read nothing, and is refused here by name instead.  Any other leading `-`
    would reach the CLI's argument parser as an option, so it is refused too;
    a file whose name starts with `-` is reachable as `./-name`."""
    parts = value.split(",") if key in LIST_PATH_ARGS else [value]
    if key in INPUT_PATH_ARGS:
        for part in parts:
            if part.startswith("-"):
                why = ("stdin is not available through this server (it carries the"
                       " JSON-RPC stream)" if part == "-" else
                       "it would be read as a command-line option; write ./" + part)
                return f"argument {key!r}: input path {part!r} is refused -- {why}"
    elif key == "out" and value.startswith("-") and value != "-":
        return (f"argument 'out': path {value!r} is refused -- it would be read as a"
                f" command-line option; write ./{value}, or '-' for the response")
    return None


def validate_arguments(name, arguments):
    """Check a tool call against the schema this server ADVERTISES.

    TODO #287.  Every tool's input_schema carries "additionalProperties": False
    and a "required" list, and those go out in tools/list -- they are what an
    agent reads to decide what to send.  Nothing enforced them: an unknown
    argument was silently dropped, the call succeeded, and the response did not
    mention it.

    That is TODO #274's defect at the agent boundary.  #274 found `enc --aead`
    failing OPEN in Java -- the operator asked for authenticated encryption,
    got confidentiality only, exit 0, a valid-looking artifact, no signal -- and
    fixed it by rejecting unknown flags.  Here the same misspelling of `aead`
    dropped authentication just as quietly, and the caller is an LLM reading a
    schema that says violations are reported.  A declared constraint that is
    never checked is worse than no constraint: it invites the assumption it is
    enforced.

    Returns an error string, or None if the arguments are acceptable.
    """
    schema = TOOLS[name]["input_schema"]
    props = schema.get("properties", {})

    for key in schema.get("required", []):
        if key not in arguments:
            return f"missing required argument: {key!r}"

    if schema.get("additionalProperties") is False:
        unknown = sorted(set(arguments) - set(props))
        if unknown:
            known = ", ".join(sorted(props))
            return (f"unknown argument(s) for {name}: {', '.join(repr(u) for u in unknown)}"
                    f" -- accepted: {known}.  Rejected rather than ignored: a dropped"
                    f" argument can silently change what the call does (e.g. 'aead').")

    for key, value in arguments.items():
        spec = props.get(key)
        if not spec:
            continue
        want = spec.get("type")
        if want == "string" and not isinstance(value, str):
            return f"argument {key!r} must be a string, got {type(value).__name__}"
        if want == "boolean" and not isinstance(value, bool):
            return f"argument {key!r} must be a boolean, got {type(value).__name__}"
        if want == "integer" and not isinstance(value, int):
            return f"argument {key!r} must be an integer, got {type(value).__name__}"
        if "enum" in spec and value not in spec["enum"]:
            return (f"argument {key!r} must be one of {spec['enum']}, got {value!r}")
        if want == "string":
            err = path_argument_error(key, value)
            if err:
                return err
    return None


def cli_result(args, out_path=None):
    """Standard tool-result shape for a CLI invocation: reports success,
    the CLI's own stdout/stderr, and (never) file contents."""
    ok, out, err, rc = run_cli(args)
    lines = [f"command: herradura {' '.join(args)}", f"exit_code: {rc}"]
    if out.strip():
        lines.append(f"stdout:\n{out.strip()}")
    if err.strip():
        lines.append(f"stderr:\n{err.strip()}")
    if ok and out_path:
        lines.append(f"output_path: {out_path}")
    text = "\n".join(lines)
    return {"content": [{"type": "text", "text": text}], "isError": not ok}


# ── Tool implementations ─────────────────────────────────────────────────────
# Every tool takes explicit file-path arguments only -- see trust model above.

def tool_genpkey(a):
    args = ["genpkey", "--algo", a["algo"], "--out", a["out"]]
    if "bits" in a and a["bits"] is not None:
        args += ["--bits", str(a["bits"])]
    return cli_result(args, out_path=a["out"])


def tool_pkey(a):
    args = ["pkey", "--in", a["in"], "--pubout", "--out", a["out"]]
    return cli_result(args, out_path=a["out"])


def tool_kex(a):
    # TODO #456: `our` is optional, because the HKEX-RNL RESPONDER step takes no
    # --our -- its private key is sampled per handshake.  The CLI refuses one
    # there, so passing it through unconditionally would make the responder
    # unreachable from here.
    args = ["kex", "--algo", a["algo"], "--their", a["their"], "--out", a["out"]]
    if a.get("our"):
        args += ["--our", a["our"]]
    if a.get("kdf"):
        args += ["--kdf", a["kdf"]]
    return cli_result(args, out_path=a["out"])


def tool_enc(a):
    args = ["enc", "--algo", a["algo"], "--in", a["in"], "--out", a["out"]]
    if a.get("key"):
        args += ["--key", a["key"]]
    if a.get("pubkey"):
        args += ["--pubkey", a["pubkey"]]
    if a.get("aead"):
        args += ["--aead"]
    if a.get("ad"):
        args += ["--ad", a["ad"]]
    return cli_result(args, out_path=a["out"])


def tool_dec(a):
    args = ["dec", "--algo", a["algo"], "--key", a["key"], "--in", a["in"], "--out", a["out"]]
    if a.get("ad"):
        args += ["--ad", a["ad"]]
    return cli_result(args, out_path=a["out"])


def tool_sign(a):
    args = ["sign", "--algo", a["algo"], "--key", a["key"], "--in", a["in"], "--out", a["out"]]
    if a.get("digest"):
        args += ["--digest", a["digest"]]
    if a.get("ring"):
        args += ["--ring", a["ring"]]
    return cli_result(args, out_path=a["out"])


def tool_verify(a):
    args = ["verify", "--algo", a["algo"], "--in", a["in"], "--sig", a["sig"]]
    if a.get("pubkey"):
        args += ["--pubkey", a["pubkey"]]
    if a.get("ring"):
        args += ["--ring", a["ring"]]
    if a.get("digest"):
        args += ["--digest", a["digest"]]
    # verify's own exit code (0=valid, 1=invalid) is the real answer here --
    # don't fold "signature didn't verify" into isError, that's a normal
    # negative result, not a tool failure.
    ok, out, err, rc = run_cli(args)
    verdict = "VALID" if rc == 0 else "INVALID"
    lines = [f"command: herradura {' '.join(args)}", f"exit_code: {rc}", f"verdict: {verdict}"]
    if out.strip():
        lines.append(f"stdout:\n{out.strip()}")
    if err.strip():
        lines.append(f"stderr:\n{err.strip()}")
    return {"content": [{"type": "text", "text": "\n".join(lines)}], "isError": rc not in (0, 1)}


def tool_dgst(a):
    out = a.get("out", "-")
    args = ["dgst", "--in", a["in"], "--out", out]
    if a.get("algo"):
        args += ["--algo", a["algo"]]
    return cli_result(args, out_path=(out if out != "-" else None))


TOOLS = {
    "herradura_genpkey": dict(
        fn=tool_genpkey,
        description="Generate a private key PEM file. Writes ONLY to the caller-supplied --out "
                    "path; never picks a path itself. See server trust model note 1-2.",
        input_schema={
            "type": "object", "required": ["algo", "out"], "additionalProperties": False,
            "properties": {
                "algo": {"type": "string", "description": "See spec/herradura-protocol-spec.json "
                          "cli_subcommands.genpkey.algos for the full, current list."},
                "out": {"type": "string", "description": "Output PEM file path."},
                "bits": {"type": "integer", "description": "Key size in bits (default 256; Stern: matrix dimension N)."},
            },
        }),
    "herradura_pkey": dict(
        fn=tool_pkey,
        description="Extract the public key from a private key PEM file.",
        input_schema={
            "type": "object", "required": ["in", "out"], "additionalProperties": False,
            "properties": {
                "in": {"type": "string", "description": "Input private-key PEM path."},
                "out": {"type": "string", "description": "Output public-key PEM path."},
            },
        }),
    "herradura_kex": dict(
        fn=tool_kex,
        description="Run one side of a key exchange (HKEX-GF or HKEX-RNL). HKEX-RNL is two-round: "
                    "the responder runs first with --their=<initiator_pub.pem> and NO `our` "
                    "(TODO #456: its private key is sampled per handshake), producing a response "
                    "PEM; the initiator then runs with its own `our` and --their=<response.pem> to "
                    "derive the same key.",
        input_schema={
            "type": "object", "required": ["algo", "their", "out"], "additionalProperties": False,
            "properties": {
                "algo": {"type": "string", "enum": ["hkex-gf", "hkex-rnl"]},
                "our": {"type": "string", "description": "This party's own private-key PEM path.  "
                        "Required for hkex-gf and for HKEX-RNL round 2; REFUSED on HKEX-RNL round 1, "
                        "whose private key is sampled per handshake (TODO #456)."},
                "their": {"type": "string", "description": "The counterparty's public-key (or, for "
                          "HKEX-RNL round 2, response) PEM path."},
                "out": {"type": "string", "description": "Output path for the derived session key "
                        "(or, for HKEX-RNL round 1, the response PEM)."},
                "kdf": {"type": "string", "enum": ["none", "hfscx-256"], "description": "Both sides "
                        "must use the same value."},
            },
        }),
    "herradura_enc": dict(
        fn=tool_enc,
        description="Encrypt a file. Symmetric algorithms take --key (a session-key PEM from "
                    "herradura_kex); asymmetric algorithms take --pubkey.",
        input_schema={
            "type": "object", "required": ["algo", "in", "out"], "additionalProperties": False,
            "properties": {
                "algo": {"type": "string"},
                "key": {"type": "string", "description": "Session-key PEM path (symmetric algos)."},
                "pubkey": {"type": "string", "description": "Recipient public-key PEM path (asymmetric algos)."},
                "in": {"type": "string"}, "out": {"type": "string"},
                "aead": {"type": "boolean", "description": "hske-nla1 or hske-nla3 only: authenticated encryption (format tag 2)."},
                "ad": {"type": "string", "description": "Associated data (requires aead=true)."},
            },
        }),
    "herradura_dec": dict(
        fn=tool_dec,
        description="Decrypt a file produced by herradura_enc.",
        input_schema={
            "type": "object", "required": ["algo", "key", "in", "out"], "additionalProperties": False,
            "properties": {
                "algo": {"type": "string"}, "key": {"type": "string", "description": "Session-key PEM "
                          "(symmetric) or private-key PEM (asymmetric)."},
                "in": {"type": "string"}, "out": {"type": "string"},
                "ad": {"type": "string", "description": "Must match the --ad used at encryption time."},
            },
        }),
    "herradura_sign": dict(
        fn=tool_sign,
        description="Sign a file with a private key, producing a signature (or ZKP proof) PEM.",
        input_schema={
            "type": "object", "required": ["algo", "key", "in", "out"], "additionalProperties": False,
            "properties": {
                "algo": {"type": "string"}, "key": {"type": "string"}, "in": {"type": "string"},
                "out": {"type": "string"},
                "digest": {"type": "string", "enum": ["none", "hfscx-256"],
                           "description": "Pre-hash. Default hfscx-256 (the whole file is "
                           "signed); none signs only its first 32 bytes."},
                "ring": {"type": "string", "description": "hpks-ring only: comma-separated member "
                          "public-key PEM paths."},
            },
        }),
    "herradura_verify": dict(
        fn=tool_verify,
        description="Verify a signature (or ZKP proof) against a message file. Returns "
                    "verdict=VALID/INVALID -- an INVALID verdict is a normal result, not a tool error.",
        input_schema={
            "type": "object", "required": ["algo", "in", "sig"], "additionalProperties": False,
            "properties": {
                "algo": {"type": "string"}, "pubkey": {"type": "string"}, "in": {"type": "string"},
                "sig": {"type": "string"},
                "digest": {"type": "string", "enum": ["none", "hfscx-256"], "description": "Must "
                          "match the value used when signing. Default hfscx-256."},
                "ring": {"type": "string", "description": "hpks-ring only: comma-separated member "
                          "public-key PEM paths."},
            },
        }),
    "herradura_dgst": dict(
        fn=tool_dgst,
        description="Compute a digest (default HFSCX-256) of a file.",
        input_schema={
            "type": "object", "required": ["in"], "additionalProperties": False,
            "properties": {
                "in": {"type": "string"},
                "out": {"type": "string", "description": "Omit (or '-') to return hex in the tool "
                        "response instead of writing a PEM file."},
                "algo": {"type": "string", "enum": ["hfscx-256", "hfscx-256-ds"]},
            },
        }),
}


# ── JSON-RPC / MCP stdio transport ───────────────────────────────────────────

def make_response(req_id, result):
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def make_error(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle_request(msg):
    method = msg.get("method")
    req_id = msg.get("id")
    is_notification = "id" not in msg

    if method == "initialize":
        result = {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        }
        return None if is_notification else make_response(req_id, result)

    if method == "notifications/initialized":
        return None  # no response to notifications

    if method == "ping":
        return None if is_notification else make_response(req_id, {})

    if method == "tools/list":
        tools = [
            {"name": name, "description": spec["description"], "inputSchema": spec["input_schema"]}
            for name, spec in TOOLS.items()
        ]
        return None if is_notification else make_response(req_id, {"tools": tools})

    if method == "tools/call":
        params = msg.get("params", {})
        name = params.get("name")
        arguments = params.get("arguments", {}) or {}
        if name not in TOOLS:
            if is_notification:
                return None
            return make_error(req_id, -32602, f"unknown tool: {name}")
        bad = validate_arguments(name, arguments)
        if bad is not None:
            result = {"content": [{"type": "text", "text": bad}], "isError": True}
            return None if is_notification else make_response(req_id, result)
        try:
            result = TOOLS[name]["fn"](arguments)
        except KeyError as e:
            result = {"content": [{"type": "text", "text": f"missing required argument: {e}"}], "isError": True}
        except Exception as e:
            log(f"tool {name} raised: {e!r}")
            result = {"content": [{"type": "text", "text": f"internal error: {e}"}], "isError": True}
        return None if is_notification else make_response(req_id, result)

    if is_notification:
        return None
    return make_error(req_id, -32601, f"method not found: {method}")


def main():
    log(f"{SERVER_NAME} v{SERVER_VERSION} starting (wraps {HERRADURA_PY}); reading stdio")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as e:
            print(json.dumps(make_error(None, -32700, f"parse error: {e}")), flush=True)
            continue
        try:
            response = handle_request(msg)
        except Exception as e:
            log(f"unhandled error: {e!r}")
            response = make_error(msg.get("id"), -32603, f"internal error: {e}")
        if response is not None:
            print(json.dumps(response), flush=True)
    log("stdin closed, exiting")


if __name__ == "__main__":
    main()
