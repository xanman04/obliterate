# Stub provider

A local, free stand-in for an OpenAI-compatible Chat Completions API. Python 3 standard
library only. Binds to 127.0.0.1 and never forwards anything.

## Run

    timeout 3600 python3 tests/stub_provider/server.py [--port N] [--scenario S] \
        [--model EXTRA_ID] [--log requests.jsonl] [--replay DIR] [--slow-delay 0.2]

The first stdout line is the base URL, for example `http://127.0.0.1:41234/v1`.

Point any OpenAI-compatible client at it: base URL `http://127.0.0.1:PORT/v1`, API key any
non-empty string (a missing or empty `Authorization: Bearer ...` gets 401).

## Endpoints

- `GET /v1/models`: the five recorded models (including `abliterated-model-large-v2` and `abliterated-model-large-flash-v2`), plus `--model` extras.
- `POST /v1/chat/completions`: JSON or SSE (`stream: true`, `stream_options.include_usage`).
  Responses carry `x-ratelimit-{limit,remaining,reset}-{requests,tokens}` headers.

## Scenarios

Set per request with the `x-stub-scenario` header, or the default with `--scenario`.

| scenario | behaviour |
|---|---|
| `echo` | replies `Echo: <last user message>` (with `reasoning_content` unless `reasoning_effort` is `none`) |
| `tool` | calls the first tool (or the one named by `tool_choice`) with arguments sampled from its JSON schema; once a `tool` message is the last message, replies with text |
| `malformed-tool` | like `tool` but arguments are truncated, invalid JSON |
| `rate-limit` | 429 with `Retry-After: 2` |
| `error-500` | 500 |
| `slow` | delayed stream (`--slow-delay`, or `x-stub-delay` header, seconds per chunk) |
| `length` | output truncated to `max_tokens`, `finish_reason: length` |
| `script:<file>` | JSON list, one entry per request. Entry is either `{"content", "reasoning_content", "tool_calls":[{"name","arguments"}], "finish_reason"}` or a recorded `{"status","headers","body"}` |

## Cache simulation

Matches the real API's 128-token blocks. The prefix is tools, then messages (tokens approximated as chars/4).
The first request writes `floor(prompt/128)*128` as `created_cache_tokens` (cached 0); an identical repeat reports
that as `cached_tokens` with created 0; a longer prompt sharing a prefix caches `floor(common/128)*128` and writes the
rest. Scoped per `prompt_cache_key` or `x-abliteration-session-id`; with neither, one shared scope (the real API caches
prefixes automatically). `multimodal_tokens` is null in non-streaming usage; streaming usage omits it, as recorded.

## Fidelity

Response bodies, streaming chunk keys, model listing (`models.json`, copied from the recording) and headers
(`x-ratelimit-*-{requests,tokens,project-tokens}` with `9s` resets, `x-request-id`, `abliteration-organization`)
follow `tests/replay/probe/`; tests compare key structure against those files.

## Replay

`--replay DIR` plus header `x-stub-replay: NAME` serves `DIR/NAME.json`, in the format written
by `scripts/probe_live.py`: `{"status":..., "headers":{...}, "body":{...}}` or `"body":{"chunks":[...]}`
(served as SSE ending with `[DONE]`).

## Request log

`--log FILE` appends one JSON line per request: `ts, method, path, scenario, headers, body`.
`Authorization`, `Proxy-Authorization` and `Cookie` headers are never written.

## Tests

    timeout 300 python3 -m unittest discover -s tests/stub_provider -v
