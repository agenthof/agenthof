# The life of a model call

One chat completion or embeddings call, from the moment a fronted agent asks
until the ledger line that records it. This is the model door. It serves two
routes, `POST /v1/chat/completions` and `POST /v1/embeddings`; the diagram below
shows the chat route, and the embeddings route differs only where noted. For the run it happens inside,
see [`lifecycle.md`](lifecycle.md). For the YAML, see
[`reference/config.md`](reference/config.md#models). For the executable proof —
the fronted call, the injected provider key, and the rendered `model_call`
audit line — see the testscript
[`cmd/agenthof/testdata/script/door_model.txtar`](../cmd/agenthof/testdata/script/door_model.txtar)
for chat and
[`cmd/agenthof/testdata/script/door_embeddings.txtar`](../cmd/agenthof/testdata/script/door_embeddings.txtar)
for embeddings.

```
  agent                         Agenthof                         provider
    |  POST /v1/chat/completions    |                               |
    |  Authorization: Bearer        |                               |
    |    <run token>                |-- logical model allowed?      |
    |  {"model":"<logical>"}        |   no → 403, model_call refused|
    |                               |   yes                          |
    |                               |-- inject per-role provider key |
    |                               |   rewrite model to provider's  |
    |                               |   POST /v1/chat/completions --> |
    |                               |                    (never the run token)
    |                               | <-- completion (or 429) ------- |
    | <-- relayed response          |-- model_call -----------------> ledger
```

## When the door exists

Every fronted step starts a listener on `127.0.0.1` and an ephemeral port.
The call out to the agent carries `X-Agenthof-Proxy-URL` and
`X-Agenthof-Run-Token`. The agent points an OpenAI-compatible client at
`<proxy URL>v1` and sends the run token as the bearer. The same listener
serves tools and exec when the agent declares them. An agent that does not
call a model ignores the headers.

The listener is reachable only from the host Agenthof runs on. The run token
is never written to the ledger. When the step finishes, the listener shuts
down and the token stops working.

## Authorize, then inject

The agent sends the **logical** model name (`"model": "planner-model"`).
That is the only name it should know. Agenthof allows the call only when
that name equals the agent's `model`. A call that names any other model, or
none, is `403` and a `model_call` with status `refused`, and the provider is
not called. The same holds for every call from an agent with no `model`: the
chat route of the model door is closed to it, and there is no gateway-wide
default.

Both routes of the model door are default-deny in the same way: an agent
reaches a class of model only by naming a model of that class. The chat route
is authorized against the agent's `model`; the embeddings route against its
`embedding_model` only.
When the relevant field is unset the call is `403`, a `model_call` `refused`
(for embeddings, with reason `embeddings not allowed for this agent`), and the
provider is not called. There is no fallback between the two: an agent that may
chat may not embed unless it declares an embedding model. The embedding model is an
ordinary entry in `gateway.models`.

On a match, Agenthof resolves the logical name to a route: a provider
endpoint, a provider model name, and a key.

- **Budgeted path.** `agenthof gateway provision` writes a per-role key at
  `.agenthof/keys/<role>.key` in the working directory, for each role of the
  **installed** configuration that owns workflows (the invoker needs a
  `provision` grant; the result is recorded in the control ledger), with
  `budget_usd_month` as that key's budget at the upstream gateway (LiteLLM).
  The model door reads that same directory. Injecting the key means the
  upstream gateway enforces the budget. An exhausted budget comes back as
  HTTP 429. Agenthof relays the 429 and records `model_call` status
  `refused`, reason `budget`. It does not copy the upstream error body into
  the ledger.
- **Unbudgeted path.** No role key file → the route's `api_key_env`. No
  budget. This is the dev path.

Agenthof does not itself cap spend. The upstream gateway does, and only on
the budgeted path.

Both routes share one code path for key injection, model rewrite and header
stripping. The route's path is appended to the endpoint's, so an endpoint
`https://host/base` is called at `/base/v1/embeddings` (or
`/base/v1/chat/completions`); any query string on the agent's request is dropped.

The outbound request's `model` is rewritten to the provider model. Its
`Authorization` is `Bearer <provider key>`. The run token is not that key.
Every `X-Agenthof-*` header and any `Cookie` are stripped before the request
leaves. The run token authenticates the agent to Agenthof and is never
forwarded upstream.

## What the ledger records

A `model_call` event names the agent, the **logical** model, and a status.
It does not contain the prompt or the completion — not the text, and not a
hash of either.

Every `model_call` carries a `call_kind` saying which model-door route made the
call: `chat` (`/v1/chat/completions`) or `embeddings` (`/v1/embeddings`). It is
stamped once by the door on every record it writes, refused and failed calls
included. The field is additive: records written before it existed carry none,
and a reader renders an unknown value verbatim. `agenthof investigate --json`
shows it as `call_kind`; `audit` has no label for it and reflects it only through
the line's token format (below).

An embeddings call is recorded as a `model_call` too, not a new event kind. Its
model is the embedding model's logical name. It carries `prompt_tokens` and
never `completion_tokens`, and `audit` prints it as
`model <name> — <N> prompt tokens`, with no completion clause. A chat call whose
provider sent no completion count is not printed that way: it renders
`<N> prompt / ? completion tokens`. Only a record written before `call_kind`
existed, which carries no kind and no completion count, falls back to the
prompt-only line. Neither the input
text nor the returned vector is recorded, nor a hash of either.

| Response | `model_call` |
| --- | --- |
| non-streaming 2xx | `succeeded`, with `prompt_tokens` and `completion_tokens` when the body carries `usage` (a present 0 is distinct from absent). On the embeddings route only `prompt_tokens` is recorded |
| `text/event-stream` | `started`. The stream is relayed. Token counts are not captured |
| HTTP 429 | `refused`, reason `budget`. The status is relayed to the agent |
| other non-2xx | `refused`, reason `upstream <code> <status text>` (e.g. `upstream 500 Internal Server Error`). The upstream's own body/reason phrase is not copied into the event |
| `text/event-stream` on the embeddings route | `failed`, reason `unexpected streaming response`, and the agent sees 502. Nothing is relayed |
| body over the route's cap (10 MiB chat, 32 MiB embeddings) | `failed`, reason `upstream response too large`, and the agent sees 502. A large embeddings batch can exceed the cap after the provider has already charged for it: batch smaller, or request `encoding_format: "base64"` |
| logical name not allowed | `refused`, and the provider is not called |
| no route for that name | `failed`, reason `model route not resolved`, and the agent sees 502 |
| the call never completes (provider unreachable, DNS/timeout, or the response is cut off) | `failed`, reason `model call did not complete`, and the agent sees 502 |

A request body over 1 MiB is rejected before any of that, with no event.

## Honest limits

Agenthof is on the path only for an agent that sends the call to the proxy
URL. A non-conforming agent that already holds a provider key can call the
provider directly. The operator's sandbox — no egress except to Agenthof's
gateways — is what prevents that, and Agenthof does not verify the sandbox.
That is the same limit as the tool and exec doors.

Streamed calls are recorded without token usage. Reading usage off the
stream is reserved. Non-streaming calls record usage when the provider
sends it.

Every upstream 429 is recorded as reason `budget`, including a plain rate
limit; batch embedding loops meet rate limits more often than chat does. On a
budgeted role the role key is sent to the endpoint of **every** route the agent
calls, so all of that role's routes must point at the gateway that issued the
key. An unbudgeted role's embeddings are unbudgeted, like its chat calls.

An agent may use exactly its one declared chat model and its one declared
embedding model. A per-role list of models is reserved. An enrolled agent
embeds only when its signed card requested an embedding model and the operator
accepted it: enrollment discloses the request and writes it as the agent's
`embedding_model`. Without one it is refused, as above. OAuth-protected model
providers are reserved; today the key is the per-role upstream key or the env
key named on the route.

`examples/model-agent` is an optional agent that makes this one call. The
quickstart's `examples/echo-agent` does not. model-agent needs an
OpenAI-compatible endpoint in `gateway.models`.
