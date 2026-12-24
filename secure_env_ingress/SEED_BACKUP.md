# Protected encrypted recovery-seed backup

## Scope and trust boundary

`secure_seed_backup` is a dedicated plugin tool and dedicated HTTPS-capability handler. It does **not** register an operation consumer, run model-provided JavaScript, use browser_exec, inspect Vault contents, search other tabs, click Reveal/Export, submit wallet forms, sign or transact. It uses the existing captured transport, exact-parent `ParentSession`, frozen profile/session/owner context, synchronous public `before_send` checks, human-control lease, bounded capability lifetime, existing HTTPS ingress and trusted conversation delivery.

This feature is included in Secure ENV 0.8.8. Its automated checks use disposable synthetic Chromium contexts and isolated test profiles. Actual wallet-specific DOM compatibility is not established by those checks; a refusal must not be bypassed with ordinary browser secret reads.

## Invocation

A new session/schema refresh may be necessary; preserve the conversation cache, do not mutate the active model toolset in place. The registered name is `secure_seed_backup`, toolset `browser`. Invocation accepts exactly:

```json
{
  "parent": "EXACT_EXISTING_SELECTED_PARENT_TARGET_ID",
  "page_url": "https://wallet.example/recovery",
  "seed_selector": "#explicit-recovery-seed",
  "word_count": 12,
  "account": "public-account.near"
}
```

These are public descriptors, **not secret values**. The example is deliberately not a guessed Meteor URL/selector. The agent supplies an already known parent and exact page URL from nonsensitive state. Never ask a human to use the server browser or provide CDP endpoints. Never read the seed to discover a selector. A query/fragment-bearing URL is refused, as is an extra argument such as password, code, seed, JavaScript or output path.

The initial feature is intentionally narrow:

- The top document only, on the exact HTTPS page URL (not just origin).
- One explicitly selected phrase element, or exactly `word_count` explicitly selected word elements in DOM order.
- `word_count` is 12, 15, 18, 21 or 24. The exported text must contain exactly that many lowercase ASCII words, each 1–16 letters, at most 512 characters before normalization. Whitespace normalizes to one space. Numbered labels, multilingual phrases, canvas, Shadow DOM and iframe-only seed views are unsupported, not reasons to broaden extraction.
- `html`, `body`, `form`, script and iframe containers are refused. There is no crawler or automatic purpose inference. An explicit narrow seed selector plus the human-visible summary is the export authority.
- Original element handles and isolated document are retained **without reading values** before approval. Replaced/detached nodes, navigation, destroyed world, origin/connection/session/profile changes or revoked human-control lease refuse. Discovery never re-resolves selectors at export time.
- The public account is a declared label authenticated inside the encrypted payload; this does **not** establish key/account ownership, NEAR derivation, wallet importability or BIP39 checksum validity.

## Human HTTPS flow

1. The configured authorized Telegram owner receives a one-use link through existing trusted delivery. The summary includes exact URL, parent, selector, word count and public account label.
2. The owner reviews that destination, downloads the optional offline restore helper, enters a **new strong backup encryption password twice**, and types `BACKUP`. Passwords have a 16–1024-character server bound; use a long unique random password, not a wallet/site password. No password or seed is sent to chat or tool arguments.
3. Only then does protected isolated-world code read the retained seed element(s), derive a key and encrypt the phrase. Raw seed bytes never cross the CDP wire; only ciphertext, random public parameters and a verification digest do. The password is carried only by the protected CDP callback, with host redaction registered before dispatch.
4. Browser code decrypts and compares its plaintext privately. Protected Python code independently decrypts/authenticates and checks the digest and public metadata privately, then writes only encrypted bytes with exclusive 0600 creation inside a 0700 `seed-backups` directory under the bound profile. No caller-supplied path, overwrite or symlink is allowed. The exact saved encrypted bytes are read back and compared.
5. The submitting HTTPS client receives the encrypted bytes, initiates a download, and retains a visible **Download encrypted seed backup again** link while that form is open. The tool receives **only** success/status, private artifact path and public account label. It never receives password, phrase, capability URL, ciphertext or digest.

The bearer link grants export authority to **any holder**; it is not a second proof of human identity. Use a private trusted chat/destination and never forward it. Existing owner/session admission authorizes issuance, not the identity of the browser opening the link. Mini-app sibling tokens are refused for this feature. Expiry, cancellation, supersession, teardown and malformed submission consume/revoke the request. Revocation events are visible before waiting for the runtime lock, including an in-flight protected call's `before_send` fence. An already committed encrypted artifact may remain after a delivery interruption; unknown is not permission to retry automatically.

The host redaction registry may keep the backup password in **profile-scoped process memory** until eviction/profile teardown, as it does other protected passwords. Python/JavaScript strings cannot be reliably zeroized. No claim of protection against a compromised server account, privileged debugger, memory/swap inspection or malicious wallet-origin script is made. The wallet origin already knows the phrase. No password or raw phrase is deliberately written to disk, logs, tool output, history, browser storage or configuration. Offline password guessing is possible against any encrypted backup: password strength is essential.

## Portable format and off-server restore

Encrypted filename: `seed-<32 random hex>.senv-backup.json`.

- Format `secure-env-seed-backup-v1`.
- PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte random salt, 32-byte key; password encoded as UTF-8 without normalization.
- AES-256-GCM, 12-byte random IV, standard 16-byte authentication tag appended to ciphertext (WebCrypto/cryptography conventions).
- Base64 `salt`, `iv`, `ciphertext`; JSON `format`, `iterations`, `aad`.
- `aad` is the exact UTF-8 canonical JSON descriptor string, authenticated but public. It contains format, parent, page URL, selector, word count and declared public account. Treat these as public metadata.
- Encrypted plaintext is UTF-8 JSON with exactly `phrase`, `account`, `page_url`. No seed or password is included in the outer envelope.

Save the encrypted download **off the server**, verify it exists in the human device's Downloads, and keep its password separately offline. A browser download event is not proof that the owner retained the file; the tool intentionally does not claim off-server persistence. Losing the password makes recovery impossible. Keep another independently verified backup before removing anything.

The form offers `secure-env-seed-restore.html`, served as inert text and downloaded as a self-contained local HTML file. Download it **before** submitting: the short-lived server may stop after completion. On the owner's trusted computer, disconnect the network and open the saved HTML file locally. Choose the encrypted file and enter its password locally. It authenticates/decrypts through WebCrypto, displays the phrase only on that human device, and makes no network requests (`connect-src 'none'`; no external assets). Clear output and close the page afterward. Never open the restore helper with a live backup in an agent-controlled browser. Synthetic tests exercise this whole download/offline restoration path, wrong-password refusal and clear action.

## Installation and verification boundaries

Install and enable the reviewed release through the supported Hermes plugin workflow. Production configuration and code activation require operator authorization; preparing or testing this package does not change a running gateway. Follow the host's supported plugin reload path separately. Existing sessions may retain their original tool schemas until refreshed.

The automated suite uses synthetic phrases and passwords only. It exercises registered-tool admission, original captured CDP, local HTTPS submission, encrypted client download, offline restore, wrong-password/tampering rejection, owner/profile/parent/URL binding, node replacement and cancellation/revocation. See the release changelog for the tested environments and coverage limits. Never test a real recovery phrase in an agent-controlled browser.

These checks do not prove live-wallet compatibility, human off-server retention, physical-device accessibility or security against a compromised runtime account. Real seed backup is a separate explicit protected operation, never an installation test.

