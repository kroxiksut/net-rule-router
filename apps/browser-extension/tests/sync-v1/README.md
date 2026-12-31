# Profile synchronization proposal v1

[Русский](README_RU.md)

This directory is an executable design for 53.5.4–6. The extension does not write profiles to NRR. Neither the service nor the native host accepts these messages. The test only imports the local copy format, normalizers and a reference decision function. Never dispatch an extension message to the reference function.

## What users agree to

1. Start locally. An installed extension, a successful service check and permission for Native Messaging do not enroll a profile. No history, current tab or exception list is sent for discovery.
2. Select a group, specific profiles, scope and fields. Two profiles of the same executable are different members. Display each recipient’s current and proposed choices, exclusions and missing capabilities. The user can keep an independent copy, link future edits or cancel without a write. A copy imports only selected values once and creates no membership.
3. Keep the local override until explicitly replaced. Resolve each field separately, starting with the temporary exact override, then the saved local choice, then the linked site or named set, then the additional connection default when applicable, then browser defaults. Only local language selectors can explicitly include subdomains in v1. A local language suffix keeps its existing priority. Reject competing assignments of the same specificity for one field at preview. Recompute the next layer on removal. An unsupported choice remains visible and unapplied.
4. On departure offer a preview of a detached copy or a return to inheritance. Revoke the grant, invalidate queued writes and stop deliveries. A permission to edit shared intent never grants website access or changes WebRTC.

## Single record

The service owns one per-user ledger. It derives the user and authorized member from a verified transport and explicit pairing. It binds a random profile identifier to that enrollment, never to the browser name or extension ID alone. The GUI, TUI and extension use the same write rules. A new field, profile or scope requires separate consent. No generic bridge write is allowed. Until that boundary exists the only supported workflow is local editing with optional read-only NRR policy.

| Property | Meaning |
|---|---|
| `v`, `group`, `epoch` | Protocol 1, opaque group and revision of the membership grant. Rotate the epoch on changes to membership or allowed fields. |
| `scope` | One value from `secondary`, `site:meet.example.test` (canonical exact host) or `named:<id>`. Selection and assignment of a named set require their own preview. A site change never creates a network rule. |
| `op`, `base` | Stable operation ID within the member and epoch, plus last acknowledged record revision. Retry the identical operation after losing the reply. A user resolution is a new operation based on the fresh snapshot. |
| `patch` | Nonempty selection of `language` and `timezone`. Missing keeps the field, `inherit` removes the override, `system` selects browser defaults, `route` follows the receiving profile’s own available NRR result. Fixed values use a canonical language tag or an IANA zone. Reserve the three mode words. |

No inferred IP, country, network path, URLs, credentials, grant, private window, temporary override, mismatch acknowledgement, script, WebRTC or fingerprint setting belongs in the operation. Store local drafts in extension storage. Never enroll page scripts. The example context and ledger in [examples.json](examples.json) are trusted fixture inputs, never message fields. The fixture IDs are intentionally short. Use opaque unpredictable IDs in a real implementation.

## Acknowledgement and recovery

- Reject unknown fields and versions. Recheck the actor, grant, epoch, scope and field mask before reading any receipt. Preview has no side effects. Approval must be bound to the exact preview and revision by the recipient, independently of message data.
- For an accepted operation persist changes, last revision per field and the receipt in one transaction. Duplicate content returns the original revision. Reuse of the ID with different content fails. Delivery of an accepted value never queues a reverse edit. No-op results carry the current revision, allocate no receipt and never advance it.
- Merge only fields unchanged since the base. If a changed field diverged, reject the whole operation and preview both versions. Wall-clock order has no authority. Deletion retains a version even when no fields remain. Compaction advances the history floor and invalidates obsolete epochs before dropping evidence. A stale base or missing history requires a fresh snapshot and review, never silent reapplication.
- Proposed limits are 16 KiB per UTF-8 envelope, depth 4, 64 ASCII characters per ID, safe integer revisions, 100 sites, 32 named sets, 64 pending operations per member and 256 receipts per retained history window. On exhaustion stop enqueueing, keep the draft, refresh and request a new preview. Never erase corrupt storage or deliver writes from a stale grant. The reference models one record, with a prevalidated context and decoded synthetic input. Transport bounds, crash-safe retention, group-wide deduplication and conflict recovery still need a service implementation and tests.
- Track locally saved, accepted, delivered, configured, observed, reload needed, missing permission, unsupported, stale and conflict per recipient and field. A service acknowledgement proves only acceptance. Separate HTTP headers from JavaScript language and Intl from Date, frames and workers. A redirected top-level document gets a new decision. An embedded resource never changes the top-level selection.

Run `node --test tests/sync-contract.test.mjs` from the extension directory on a test device. The vectors cover consent, scope, field conflicts, deletion, old revisions, retries and denied inputs. They do not establish live synchronization or a network guarantee. A future service implementation must replay the same vectors independently and check the transport, persistence, offline queue and actual browser effects.
