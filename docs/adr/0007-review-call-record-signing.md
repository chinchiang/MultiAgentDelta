[正體中文（臺灣）](#zh-tw) | [English](#english)

<a id="zh-tw"></a>

# ADR 0007：呼叫紀錄以 OpenSSH 非對稱簽章防意外、不防偽造；簽章金鑰與指紋金鑰分開

- 狀態：已採納（2026-12-29）
- 相關：#321（呼叫紀錄簽章與計入規則）、#361（受審範圍與有效性）、ADR 0004（審查包的來源標記）、`scripts/vibesec_signing.py`、`scripts/review_packet.py`、`scripts/review_provider.py`、`scripts/g4_review.py`、`config/review-signers`、`schemas/call-record.schema.json`

## 背景

`scripts/g4_review.py` 會檢查審查紀錄的形狀（至少兩個不同 `family`、每個角色有第 1 輪獨立意見、分歧交人工、不多數決）。但審查紀錄是人工或 harness 寫出的 YAML，`raw_ref` 原本選填且不驗證：agent 可以沒有呼叫外部 provider 就憑空編出第二個 family 的意見，或在金鑰缺席時「補」一筆意見，甚至把舊的呼叫結果套到另一份 commit 的審查紀錄上。

同時，CI 必須能在不持有任何 secret 的情況下驗證呼叫紀錄；且 CI 環境沒有安裝 Python `cryptography` 套件。

## 決定

1. **以 OpenSSH 非對稱簽章（`ssh-keygen -Y sign` / `-Y verify`）簽章呼叫紀錄。** `review_provider.py` 在每一次非 `missing` 結果（`ran`、`refused`、`timeout`、`error`）都把呼叫結果、送出的審查包 SHA-256、受審範圍（受審 commit 與各涵蓋檔案在該 commit 的 git blob ID）、`round`、`peer_opinions_included`（由 `review_provider` 自行檢查審查包，不採信呼叫端）與回應意見（去除信心欄位）以固定格式序列化後簽章，namespace 固定為 `vibesec-review-call`。不新增 Python 相依。
2. **防的是意外與被誘導，不防偽造。** 與 ADR 0004（來源標記）同一個威脅模型：這道防線擋得住 agent 幻覺編意見、prompt injection 誘導、金鑰缺席時補假意見，或誤把舊呼叫結果套到別的 commit。它不防讀得到本機簽章私鑰的操作者刻意偽造；防刻意偽造仍由既有的非作者 approve（職責分離、`external-trust`）把關。
3. **非對稱簽章讓 CI 無需任何 secret。** 私鑰只存在維護者本機（`~/.config/vibesec/review-signing-key`，ed25519，權限 0600，工具不自動建立）；公鑰列在受信任樹的 OpenSSH `allowed_signers` 檔（`config/review-signers`，納入 CODEOWNERS），可列多把以便輪替。CI 以受信任樹（base 分支）的 `config/review-signers` 驗證，PR 改不了自己的信任錨。
4. **簽章金鑰與指紋金鑰分開。** 指紋金鑰（`~/.config/vibesec/fingerprint-key`）是對稱金鑰，用途是審查包遮罩指紋與來源標記（ADR 0004），由 `review_packet.py` 首次執行時自動建立；簽章金鑰是非對稱金鑰，只用來簽呼叫紀錄，由維護者手動產生並將公鑰提交到受信任樹。兩者用途、生命週期與信任邊界不同，不得共用。
5. **不符計入規則的外部意見不計入，不是整份紀錄違規。** `g4_review.py` 只對 `config/providers.yaml` 內的 provider 要求有效呼叫紀錄（`claude-code-subagent` 免附，缺席狀態不強制）。缺 `raw_ref`、簽章無效、公鑰不在 `allowed_signers`、受審 commit 不同、第 1 輪 `peer_opinions_included` 不是 `false`，或任一受檢欄位（含逐字 `rationale`）不符時，該意見不計入 family 數與角色覆蓋，並在 `status_reason` 點名；紀錄其餘有效部分（例如 sub-agent 發現的 blocking 問題）照常判定。`ssh-keygen` 缺席時回報工具缺席（G4 `incomplete`，AGENTS.md 規則 2）。

## 後果

- 簽章與驗證的實作只有一份（`scripts/vibesec_signing.py`）；呼叫紀錄提交到 `reviews/g4/calls/<SHA-256>.json`，審查包本身不提交。
- 沒有簽章私鑰時，`review_provider.py` 在送出審查包前停下並回 `state: missing`，不呼叫模型。
- `config/review-signers` 尚未登錄公鑰時，所有外部意見都不計入（原因寫明「沒有受信任的簽章公鑰」），G4 停在 `incomplete`（fail-closed）。
- 不得因導入呼叫紀錄而放寬既有檢查（`external-trust`、family 門檻、`allowed_data_classes`）。若日後要防本機偽造，須另開 ADR 討論金鑰隔離（獨立行程／使用者或由 CI 呼叫 provider）。

---

<a id="english"></a>

# ADR 0007: Call records use OpenSSH asymmetric signatures to guard against accidents, not forgery; the signing key is separate from the fingerprint key

- Status: accepted (2026-12-29)
- Related: #321 (call record signing and counting rules), #361 (review scope and freshness), ADR 0004 (review packet provenance mark), `scripts/vibesec_signing.py`, `scripts/review_packet.py`, `scripts/review_provider.py`, `scripts/g4_review.py`, `config/review-signers`, `schemas/call-record.schema.json`

## Context

`scripts/g4_review.py` enforces the shape of a review record (at least two distinct families, an independent round-1 opinion per role, human ruling on disagreement, no majority vote). However, the review record is YAML authored by a human or harness, and `raw_ref` was optional and unverified: an agent could fabricate a second-family opinion without calling an external provider, fill in an opinion when an API key was missing, or reuse an old call output on a different commit's review record.

At the same time, CI must verify call records without holding any secret, and the CI environment does not install the Python `cryptography` package.

## Decision

1. **Sign call records with OpenSSH asymmetric signatures (`ssh-keygen -Y sign` / `-Y verify`).** For every non-`missing` outcome (`ran`, `refused`, `timeout`, `error`), `review_provider.py` canonically serializes and signs the call result, the SHA-256 of the sent review packet, the review scope (reviewed commit plus git blob IDs of covered files at that commit), `round`, `peer_opinions_included` (determined by `review_provider` from the packet itself, never trusted from caller arguments), and the response opinion (with confidence fields stripped), using the fixed namespace `vibesec-review-call`. No new Python dependency is added.
2. **Guard against accidents and manipulation, not forgery.** This shares the threat model of ADR 0004 (provenance mark): it stops hallucinated opinions, prompt-injection manipulation, fabricated opinions when a key is missing, and accidental reuse of stale call results across commits. It does not stop a local operator who can read the signing private key from deliberately forging a record; deliberate forgery remains guarded by non-author approval (separation of duties, `external-trust`).
3. **Asymmetric signing lets CI verify without any secret.** The private key lives only on the maintainer's machine (`~/.config/vibesec/review-signing-key`, ed25519, mode 0600, never auto-created by tools). Public keys are listed in the trusted tree's OpenSSH `allowed_signers` file (`config/review-signers`, covered by CODEOWNERS), which supports multiple keys for rotation. CI verifies against the trusted tree's (base branch's) `config/review-signers`, so a PR cannot alter its own trust anchor.
4. **Keep the signing key separate from the fingerprint key.** The fingerprint key (`~/.config/vibesec/fingerprint-key`) is a symmetric key used for masking fingerprints and review packet provenance marks (ADR 0004), auto-created on first run of `review_packet.py`. The signing key is an asymmetric key used solely to sign call records, manually generated by a maintainer with its public key committed to the trusted tree. They have different purposes, lifecycles, and trust boundaries and must never be shared.
5. **An external opinion that fails counting rules is uncounted, not a whole-record violation.** `g4_review.py` requires a valid call record only for providers listed in `config/providers.yaml` (`claude-code-subagent` is exempt; absent states are not required to have one). A missing `raw_ref`, invalid signature, untrusted key, mismatched commit, round-1 `peer_opinions_included` other than `false`, or any field mismatch (including verbatim `rationale`) makes that opinion uncounted toward family count and role coverage, named in `status_reason`; the rest of the record (such as a blocking finding from the sub-agent) is still evaluated normally. If `ssh-keygen` is absent, G4 records tool missing (`incomplete`, AGENTS.md rule 2).

## Consequences

- Signing and verification have a single implementation (`scripts/vibesec_signing.py`); call records are committed under `reviews/g4/calls/<SHA-256>.json`, while review packets themselves are never committed.
- When no signing private key is available, `review_provider.py` stops before sending the packet and returns `state: missing` without calling the model.
- When `config/review-signers` has no public keys yet, no external opinion is counted (with an explicit reason) and G4 stays `incomplete` (fail-closed).
- Existing checks (`external-trust`, family threshold, `allowed_data_classes`) must not be relaxed because of call records. If local anti-forgery is ever needed, a separate ADR must address key isolation (a separate process/user or CI-side provider calls).
