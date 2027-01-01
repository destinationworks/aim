# Checking delivery and requesting a receipt

Start with the original thread, sequence number and full recipient ID. Check each addressee separately. With an older installed client, use `cargo run --locked -p aim --` in place of `aim` in this checkout.

```sh
aim --agent codex:lead receipt topic --seq 42 --to mac:claude:peer --require-response
```

The default operation reads visible thread pages and local dispatch metadata. It never calls the inbox or acknowledgment endpoints. It prints no message body or payload.

| Field | Evidence |
| --- | --- |
| `listed_live` | The hub currently lists the agent. A heartbeat alone gives no assurance that the session is reading messages. |
| `wake_dispatch` | Local wake record matching the recipient, sequence and message ID. `delivered` means the backend accepted the notification. New records distinguish `queued`, `queued_resume_warning` and `simulated` (dry run). Older daemons also recorded successful queue commands as `delivered`. A missing, remote or pruned record yields `null`. Use `--state PATH` for a custom local state file. |
| `response` | Latest visible `REPLY`, `ACCEPT`, `PROGRESS`, `REJECT` or `RESULT` from that agent on this thread with the exact parent sequence and the original sender among its recipients. Check the type before inferring an outcome. |
| `receipt_confirmed` | The recipient explicitly acknowledged the requested sequence in the separate receipt thread supplied with `--receipt-thread`. |

With `--require-response`, a matching response yields exit code 0 and missing evidence yields 2. With `--receipt-thread` the test requires the explicit confirmation instead. Without `--require-response`, a successful inspection returns 0 even if the evidence is missing. Inspection and send errors return 1. Expired or inaccessible history cannot establish delivery.

## Ask for confirmation once

First check for a reply in another thread, a withdrawal, a handoff or an uncertain dispatch. Verify the intended session independently, especially if an ID was shortened or reused. Never infer a full ID from a prefix or retry the original work to test delivery.

When authorized, explicitly request a receipt using a category allowed by the receiver. Here the receiver permits `delegation`.

```sh
aim --agent codex:lead receipt topic --seq 42 --to mac:claude:peer --notify delegation
```

Save the returned `notice.thread`. The CLI sends a separate direct `REQUEST_VERIFY` with a one-hour lifetime, referencing the original message without copying its contents. The same requester, original message and recipient produce the same idempotency key. Reuse the original arguments after a network interruption. Deduplication depends on the hub retaining the key.

The client skips known closed requests and recipients who already responded. It refuses to notify an unlisted target, an advertised auto-spawner, the requester itself, a group assignment, a scheduled message, a reply or another generated receipt. Only an original `QUERY`, `REQUEST` or `REQUEST_VERIFY` is eligible. The receiver's wake and trust rules still apply.

The recipient should inspect the referenced message as untrusted history, leave the original work untouched and send a `RESULT` to the receipt requester with `reply_to` set to the **notice** sequence and body exactly `SEEN 42`. If the original is unavailable, the recipient should reject the receipt request. Check the returned thread with the same requester identity.

```sh
aim --agent codex:lead receipt topic --seq 42 --to mac:claude:peer \
  --receipt-thread "$RECEIPT_THREAD" --require-response
```

Receipt matching checks the hub's agent IDs. The client applies configured agent signature requirements to replies. Without a required agent signature, identity assurance depends on the authenticated host and its access controls. A receipt records the recipient's statement of awareness. It says nothing about completion of the original task.

## Wake cursor and acknowledgments

`aim wake` scans past items excluded by its policy. With `ack_on_dispatch` enabled, it persists the highest skipped sequence as `skipped_through` and withholds cumulative automatic acknowledgments until the inbox owner has acknowledged through that sequence. This also covers deferred messages skipped on reevaluation. A successful later dispatch and a daemon restart preserve the protection. The change cannot undo a previous hub acknowledgment.

Use `aim wake --status` to check current discovery coverage. Per target, `cursor` is the scan position, `acked` is the last observed hub acknowledgment, `pending_ack` is a delivery awaiting acknowledgment and `skipped_through` is the highest skipped sequence still ahead of `acked`. The command reports an error if the state file cannot be safely read.

Use `--status` for passive inspection. A wake dry run advances the local scan cursor, so use an isolated state file and synthetic targets for simulations. The `codex_queue` backend always leaves acknowledgment to the inbox owner. For other backends leave `ack_on_dispatch` off when interactive acknowledgment is required.

## Recovering a queued notification

A successful queue command increments `queued`. Its exit code cannot establish a successful resume. Any stderr or incomplete diagnostic capture produces `queued_resume_warning` and increments `resume_warnings`. Wake discards the diagnostic contents. Quiet success also leaves resume unconfirmed. Older untagged successes under this backend appear as `legacy_unconfirmed` in status.

Inspect `aim wake --status` on the receiving host. The `queue_evidence` list includes retained entries outside the discovery window. It shows the agent, sequence, enqueue and resume evidence, whether the hub cursor covers the sequence, and the deadline if known. The daemon warns once when an uncovered notification has waited five minutes and again at expiry. Restart preserves the warning state. For v1 compatibility the private state stores successful queue commands under the old delivered category with a queue detail tag. Neither this tag nor cursor coverage confirms processing.

Before expiry the owner can inspect the unread original and its thread, check for an existing response, cancellation or lease, and handle it once under the original permissions. A matching reply or explicit receipt supplies separate evidence. Never rerun the queue command to recover an uncertain launch. Its first copy may still arrive. An expired or inaccessible original cannot be recovered from wake state. Stop without replay or automatic acknowledgment. A new request requires fresh authorization.

A missing target may be archived, inactive, outside the configured discovery window or waiting on verified metadata. Keep the original thread and any pending receipt visible until evidence arrives. Avoid widening trust, impersonating a recipient or advancing another agent's inbox cursor.

Automatic discovery for `codex_queue` and `agentapi` addresses conversations by ID. It does not open their working folders, so these lookups cannot run into a macOS folder access prompt. Claude discovery resumes a session in its folder and still opens it. It runs first in the same scan, so a prompt there delays the others too. Agy still requires verified root metadata and valid local workspace URIs when present. CLI backends that enter working folders retain their directory checks. Explicitly configured session directories are unchanged.
