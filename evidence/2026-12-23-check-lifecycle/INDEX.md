# Claim index — check lifecycle

Pinned postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
Paths: transactors `src/xrpld/app/tx/detail/`, macros
`include/xrpl/protocol/detail/`, helpers as cited.

| Claim | Citation; harness case | Status |
|---|---|---|
| Tx types 16/17/18, fields, delegatable, featureChecks (S1) | transactions.macro:248-286; constants_and_types | documented-only |
| Entry ltCHECK 0x0043 required/optional, no soeDEFAULT (S1) | ledger_entries.macro:61-74; constants_and_types | documented-only |
| Keylet namespace C, account+seq, by-ID verbatim (S1) | Indexes.cpp:80,338-341; Indexes.h:182-186; constants_and_types | documented-only |
| Generic gate order, temDISABLED first, no overrides (S1) | Transactor.h:375-379,410-435; amendment_gate_order | verified |
| Create preflight self/amount (S2) | CreateCheck.cpp:31-49; create_preflight_self_and_amount | verified |
| Create preflight currency/expiry-0 order (S2) | CreateCheck.cpp:50-64; create_preflight_currency_expiry_order | verified |
| Create preclaim no-dst/disallow/pseudo (S2) | CreateCheck.cpp:72-92; create_preclaim_no_dst_disallow_pseudo | verified |
| Create preclaim dest tag (S2) | CreateCheck.cpp:94-100; create_preclaim_dest_tag | verified |
| Create preclaim IOU freeze global/src/dst (S2) | CreateCheck.cpp:102-148; create_preclaim_frozen_iou | verified |
| Freeze skips native/issuer==src/issuer==dst (S2) | CreateCheck.cpp:102-148; create_preclaim_frozen_skips | verified |
| Expiry equality is expired, hasExpired >= (S2) | View.cpp:175-182; expiry_boundary_equality_expired | verified |
| Create expired last after freeze (S2) | CreateCheck.cpp:149-153; create_preclaim_expired_last | verified |
| Create reserve equality, missing account (S3) | CreateCheck.cpp:160-173; create_apply_reserve_equality | verified |
| Create dir-full partial mutation (S3) | CreateCheck.cpp:195-234; create_apply_dir_full_partial | verified |
| Cash preflight exactly one Amount/DeliverMin (S4) | CashCheck.cpp:38-48; cash_preflight_exactly_one | verified |
| Cash preflight amount/currency (S4) | CashCheck.cpp:50-63; cash_preflight_amount_currency | verified |
| Cash preclaim entry/permission/self (S4) | CashCheck.cpp:71-104; cash_preclaim_entry_permission_self | verified |
| Cash preclaim tag before expiry (S4) | CashCheck.cpp:106-121; cash_preclaim_tag_expiry_order | verified |
| Cash asset match, value>SendMax tecPATH_PARTIAL (S4) | CashCheck.cpp:123-148; cash_preclaim_asset_match | verified |
| Cash funds native +increment, frozen zero (S4) | CashCheck.cpp:150-173; cash_preclaim_funds_native_increment | verified |
| Cash IOU trustline gate, issuer exists (S4) | CashCheck.cpp:178-196; cash_preclaim_iou_trustline_gate | verified |
| Cash IOU require-auth, dst frozen (S4) | CashCheck.cpp:198-234; cash_preclaim_iou_auth_frozen | verified |
| Cash native Amount exact, unfunded (S5) | CashCheck.cpp:286-325; cash_native_amount_exact | verified |
| Cash native DeliverMin max/min formula (S5) | CashCheck.cpp:298-302; cash_native_deliver_min_partial | verified |
| Cash native DeliverMin unfunded boundary (S5) | CashCheck.cpp:304-312; cash_native_deliver_min_unfunded | verified |
| Cash IOU Amount flow result propagation (S5) | CashCheck.cpp:327-475; cash_iou_amount_flow | verified |
| Cash IOU DeliverMin floor tecPATH_PARTIAL (S5) | CashCheck.cpp:455-463; cash_iou_deliver_min_floor | verified |
| Cash IOU trustline creation reserve (S5) | CashCheck.cpp:341-431; cash_iou_trustline_creation_reserve | verified |
| Cancel who may, unexpired (S6) | CancelCheck.cpp:56-69; cancel_preclaim_who_unexpired | verified |
| Cancel expiry boundary equality frees anyone (S6) | CancelCheck.cpp:56-69; cancel_preclaim_expiry_boundary | verified |
| Cancel apply release, dir failures partial (S6) | CancelCheck.cpp:73-121; cancel_apply_release | verified |
| Cash native transferXRP failure propagates (S5) | CashCheck.cpp:318-325; cash_native_transfer_failure | verified |
| Cash IOU truster target, limit tweak gate, metadata (S5) | CashCheck.cpp:344,360-370,414-431,464-472; cash_iou_trustline_target_metadata | verified |
| Cash settlement dirRemove tefBAD_LEDGER partial (S5) | CashCheck.cpp:478-513; cash_settlement_dir_failures | verified |
| ValidAMM ttCHECK_CASH finalizeDEX, fixCheckThreading (S7) | InvariantCheck.cpp:2236-2239; ApplyStateTable.cpp:687-695; rpc_check_selector_documented | documented-only |
| Account-delete obligation ltCHECK (S7) | DeleteAccount.cpp:201-226; account_delete_obligation | verified |
| RPC check selector hex-only X-macro (S7) | LedgerEntry.cpp:138-142,757-766; rpc_check_selector_documented | documented-only |
| Lifecycle create/cash/delete-gone (S3-S6) | CreateCheck.cpp:157-235; CashCheck.cpp:478-513; lifecycle_create_cash_native | verified |
| Lifecycle create/cancel after expiry (S3,S6) | CancelCheck.cpp:56-121; lifecycle_create_cancel_third_after_expiry | verified |
| Exact TER values (S8) | TER.h:244 anchors; exact_result_codes | documented-only |
| Constants digest full SHA-256 | harness/model.py; constants_canonical_sha256_full | verified |
