# Formguide call trace in OpenWebUI

## Live Formguide call

At 17:21:49 UTC on 26 December 2026, an isolated OpenWebUI v0.11.4 instance received six ranking rows from the public Formguide MCP endpoint. A scripted model selected the read-only `get_frontier` tool. WARDEN applied an outbound-review policy for the run, asked for confirmation and forwarded exactly one call after the adapter recorded the approval. The definition fingerprints agreed on both attempts. The result appeared in the same OpenWebUI chat.

The CLI matched the address and complete tool-set digest to the after snapshot from HISTOR change 1049608. [Live trace from the WARDEN CLI](live-trace.json) · [Result metadata](live-result.json) · [HISTOR change evidence](https://histor.modelmarket.dev/api/v1/changes/1049608/evidence)

## Archived-snapshot replay

On 26 December 2026, we ran OpenWebUI v0.11.4 with WARDEN built from source and an isolated MCP fixture. The fixture served the archived Formguide tool definition from HISTOR change 1049608 and returned an empty, schema-valid test result. The test policy required confirmation for this fixture. [Archived Formguide change](https://histor.modelmarket.dev/api/v1/changes/1049608/evidence)

| What the test verified | Result |
|---|---|
| Before confirmation | OpenWebUI received an approval request. The fixture received zero calls. |
| After confirmation in the same chat | OpenWebUI's adapter recorded the grant. WARDEN linked it to one retry using the same tool definition and forwarded the call once. |
| Result | The gateway recorded and wrote a result, and the OpenWebUI chat received it. |
| Public HISTOR lookup | The CLI matched the endpoint and tool-set digest to the after snapshot of change 1049608. |
| Local trace fields | The trace contained no arguments, result contents, approval code, chat ID or user ID. |

[Trace from the WARDEN CLI](trace.json) · [Gateway and trace commands](../../gateway.md#inspect-one-mcp-call)
