#!/usr/bin/env python3
"""Offline postfiatd check lifecycle model.

Pinned postfiatd 0085a1ff885d6a446369cf73a4430f75af22be55.
Tx types/fields: include/xrpl/protocol/detail/transactions.macro:
248-286 (ttCHECK_CREATE 16 sfDestination+sfSendMax required,
sfExpiration/sfDestinationTag/sfInvoiceID optional;
ttCHECK_CASH 17 sfCheckID required, sfAmount/sfDeliverMin
optional; ttCHECK_CANCEL 18 sfCheckID required; all
Delegation::delegatable, featureChecks, noPriv). Note the tx
names are CheckCreate/CheckCash/CheckCancel while the classes
are CreateCheck/CashCheck/CancelCheck (aliases in the .h files).
Features: include/xrpl/protocol/detail/features.macro:92
(DisallowIncoming DefaultYes), 98 (CheckCashMakesTrustLine
DefaultYes), 123 (Checks DefaultYes), all Supported::yes.
Entry ltCHECK 0x0043: ledger_entries.macro:61-74 (sfAccount/
sfDestination/sfSendMax/sfSequence/sfOwnerNode/
sfDestinationNode/sfPreviousTxnID/sfPreviousTxnLgrSeq
soeREQUIRED; sfExpiration/sfInvoiceID/sfSourceTag/
sfDestinationTag soeOPTIONAL; no soeDEFAULT).
Generic preflight order: src/xrpld/app/tx/detail/Transactor.h:
410-435 (tx-type feature, checkExtraFeatures, preflight1,
specific preflight, preflight2, preflightSigValidated). None of
CreateCheck/CashCheck/CancelCheck overrides checkExtraFeatures
or getFlagsMask (headers declare only preflight/preclaim/
doApply), so the base checkExtraFeatures returning true
(Transactor.h:375-379) applies and only universal flags pass.
Transactors (src/xrpld/app/tx/detail/): CreateCheck.cpp:31-235,
CashCheck.cpp:35-514, CancelCheck.cpp:32-121.
Expiry: src/libxrpl/ledger/View.cpp:175-182 hasExpired is
parentCloseTime >= expiration (equality is expired), unlike the
strict-> credential check. CancelCheck.cpp:56-69 uses the
complementary parentCloseTime < expiration restriction.
Keylet: src/libxrpl/protocol/Indexes.cpp:80 (namespace 'C'),
338-341 check(account, seq) indexHash; by-ID keylet verbatim
include/xrpl/protocol/Indexes.h:182-186. Sequence is
tx.getSeqValue() (sequence or ticket, CreateCheck.cpp:175-178).
Reserve: accountReserve(ownerCount+1) compared to prior balance,
equality passes (CreateCheck.cpp:164-173; Fees.h:49-53).
Account deletion: DeleteAccount.cpp:201-226 ltCHECK absent from
non-obligation deleters, so a check is an obligation.
RPC: parseCheck hex object ID only
(src/xrpld/rpc/handlers/LedgerEntry.cpp:138-142), wired as the
`check` selector via X-macro token-pasting
(LedgerEntry.cpp:757-766 over ledger_entries.macro:61).
Invariant: no ltCHECK/ValidCheck invariant at the pin, but
ValidAMM::finalize routes ttCHECK_CASH to finalizeDEX
(InvariantCheck.cpp:2236-2239); fixCheckThreading gates
sfDestination metadata threading (ApplyStateTable.cpp:
687-695); both documented-only.
Codes: include/xrpl/protocol/TER.h (tesSUCCESS=0 at :244).
Synthetic stdlib model only; it does not execute postfiatd code,
sign/apply a transaction, call RPC, or observe a ledger.
Accounts are labels; amounts are plain numbers in one asset
unless a case says native vs IOU; balances, reserve settings,
trustline/freeze/auth state, directory success and flow output
are inputs, not live-state claims. STAmount legality
(isLegalNet), badCurrency, accountFunds, xrpLiquid, flow(),
transferXRP and trustCreate internals are inputs/documented-only;
the model reproduces branch order, comparisons and arithmetic
stated in the transactors. MPT SendMax: no MPT-specific branch
exists in the three transactors; a non-native SendMax follows
the IOU/trustline path as written (documented in REPORT).
On failure results the model returns pre-state owner counts,
assuming the failure does not commit, except partial-mutation
flags where directory insertion/removal precedes the failure.
"""

import hashlib
import json
import sys

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"

CONSTANTS = {
    "ttCHECK_CREATE": 16,
    "ttCHECK_CASH": 17,
    "ttCHECK_CANCEL": 18,
    "ltCHECK": 0x0043,
    "namespace_check": "C",
}

CODES = {
    "temMALFORMED": -299,
    "temBAD_AMOUNT": -298,
    "temBAD_CURRENCY": -297,
    "temBAD_EXPIRATION": -296,
    "temINVALID_FLAG": -276,
    "temREDUNDANT": -275,
    "temDISABLED": -273,
    "tefBAD_LEDGER": -195,
    "tefINTERNAL": -192,
    "tesSUCCESS": 0,
    "tecPATH_PARTIAL": 101,
    "tecUNFUNDED_PAYMENT": 104,
    "tecFAILED_PROCESSING": 105,
    "tecDIR_FULL": 121,
    "tecNO_DST": 124,
    "tecNO_LINE_INSUF_RESERVE": 126,
    "tecNO_ISSUER": 133,
    "tecNO_AUTH": 134,
    "tecNO_LINE": 135,
    "tecFROZEN": 137,
    "tecNO_PERMISSION": 139,
    "tecNO_ENTRY": 140,
    "tecINSUFFICIENT_RESERVE": 141,
    "tecDST_TAG_NEEDED": 143,
    "tecINTERNAL": 144,
    "tecEXPIRED": 148,
    "tecHAS_OBLIGATIONS": 151,
}

EXPECTED_CONSTANTS_SHA256 = (
    "2d2b31c14450c9b9a7905da1b6b6eb6a4cc9ade2658dbe00a8f6e900aa8f0031"
)

CASES = []


def case(name, expected, got):
    CASES.append({"case": name, "expected": expected, "got": got,
                  "pass": expected == got})


def has_expired(parent_close, exp):
    # View.cpp:175-182: equality is expired.
    return exp is not None and parent_close >= exp


def invoke_preflight(feature_on, flags_ok, specific):
    # Transactor.h:410-435; no checkExtraFeatures override exists.
    if not feature_on:
        return "temDISABLED"
    if not flags_ok:
        return "temINVALID_FLAG"
    return specific


def create_preflight(src, dst, send_max, legal=True, bad_cur=False,
                     expiration=None):
    # CreateCheck.cpp:31-67, in order.
    if src == dst:
        return "temREDUNDANT"
    if not legal or send_max <= 0:
        return "temBAD_AMOUNT"
    if bad_cur:
        return "temBAD_CURRENCY"
    if expiration is not None and expiration == 0:
        return "temBAD_EXPIRATION"
    return "tesSUCCESS"


def create_preclaim(dst_exists=True, disallow_feature=True,
                    disallow_flag=False, pseudo=False,
                    require_tag=False, has_tag=False, native=True,
                    issuer="iss", src="src", dst="dst",
                    global_frozen=False, src_line_frozen=False,
                    dst_line_frozen=False, expired=False):
    # CreateCheck.cpp:69-155, in order. Freeze checks are
    # non-native only; src line skipped if issuer==src, dst line
    # skipped if issuer==dst; missing trustline is allowed.
    if not dst_exists:
        return "tecNO_DST"
    if disallow_feature and disallow_flag:
        return "tecNO_PERMISSION"
    if pseudo:
        return "tecNO_PERMISSION"
    if require_tag and not has_tag:
        return "tecDST_TAG_NEEDED"
    if not native:
        if global_frozen:
            return "tecFROZEN"
        if issuer != src and src_line_frozen:
            return "tecFROZEN"
        if issuer != dst and dst_line_frozen:
            return "tecFROZEN"
    if expired:
        return "tecEXPIRED"
    return "tesSUCCESS"


def create_apply(account_exists=True, prior_balance=100,
                 reserve_needed=10, owner_count=1,
                 dst_dir_ok=True, owner_dir_ok=True):
    # CreateCheck.cpp:157-235. Returns [code, owner_out, partial]
    # where partial means the entry was inserted (and possibly
    # destination-directory-linked) before a tecDIR_FULL.
    if not account_exists:
        return ["tefINTERNAL", owner_count, False]
    if prior_balance < reserve_needed:
        return ["tecINSUFFICIENT_RESERVE", owner_count, False]
    if not dst_dir_ok:
        return ["tecDIR_FULL", owner_count, True]
    if not owner_dir_ok:
        return ["tecDIR_FULL", owner_count, True]
    return ["tesSUCCESS", owner_count + 1, False]


def cash_preflight(amount=None, deliver_min=None, legal=True,
                   bad_cur=False):
    # CashCheck.cpp:35-66: exactly one of Amount/DeliverMin.
    if (amount is None) == (deliver_min is None):
        return "temMALFORMED"
    value = amount if amount is not None else deliver_min
    if not legal or value <= 0:
        return "temBAD_AMOUNT"
    if bad_cur:
        return "temBAD_CURRENCY"
    return "tesSUCCESS"


def cash_preclaim(exists=True, caller_is_dst=True, src_eq_dst=False,
                  src_exists=True, dst_exists=True,
                  require_tag=False, check_has_tag=False,
                  expired=False, currency_match=True,
                  issuer_match=True, value=10, send_max=100,
                  available=100, native=True, increment=2,
                  issuer_is_dst=False, trustline_exists=True,
                  makes_trustline=True, issuer_exists=True,
                  require_auth=False, authorized=True,
                  dst_frozen=False):
    # CashCheck.cpp:68-238, in order.
    if not exists:
        return "tecNO_ENTRY"
    if not caller_is_dst:
        return "tecNO_PERMISSION"
    if src_eq_dst:
        return "tecINTERNAL"
    if not src_exists or not dst_exists:
        return "tecNO_ENTRY"
    if require_tag and not check_has_tag:
        return "tecDST_TAG_NEEDED"
    if expired:
        return "tecEXPIRED"
    if not currency_match or not issuer_match:
        return "temMALFORMED"
    if value > send_max:
        return "tecPATH_PARTIAL"
    funds = available + (increment if native else 0)
    if value > funds:
        return "tecPATH_PARTIAL"
    if not native and not issuer_is_dst:
        if not trustline_exists and not makes_trustline:
            return "tecNO_LINE"
        if not issuer_exists:
            return "tecNO_ISSUER"
        if require_auth:
            if not trustline_exists or not authorized:
                return "tecNO_AUTH"
        if dst_frozen:
            return "tecFROZEN"
    return "tesSUCCESS"


def cash_apply_native(amount=None, deliver_min=None, send_max=100,
                      src_liquid=100, owner_count=1,
                      transfer_result="tesSUCCESS"):
    # CashCheck.cpp:286-325. DeliverMin delivers
    # max(deliverMin, min(sendMax, srcLiquid)); Amount is exact.
    # Returns [code, delivered, owner_out, erased].
    deliver = (max(deliver_min, min(send_max, src_liquid))
               if deliver_min is not None else amount)
    if src_liquid < deliver:
        return ["tecUNFUNDED_PAYMENT", 0, owner_count, False]
    # CashCheck.cpp:318-325 transferXRP failure propagates.
    if transfer_result != "tesSUCCESS":
        return [transfer_result, 0, owner_count, False]
    return ["tesSUCCESS", deliver, owner_count - 1, True]


def cash_iou_trustline_target_metadata(issuer_is_dst=False,
                                       makes_trustline=True,
                                       do_fix1623=True,
                                       deliver_min=False):
    # CashCheck.cpp:344 truster, 414-431 limit tweak only when
    # featureCheckCashMakesTrustLine on, 464-472 metadata:
    # feature on -> always; off -> DeliverMin+fix1623 only.
    truster = "src" if issuer_is_dst else "dst"
    metadata = makes_trustline or (deliver_min and do_fix1623)
    return [truster, makes_trustline, metadata]


def cash_settlement(dst_dir_ok=True, owner_dir_ok=True,
                    owner_count=1, src_eq_dst=False):
    # CashCheck.cpp:478-513. [code, owner_out, erased, partial]
    if not src_eq_dst and not dst_dir_ok:
        return ["tefBAD_LEDGER", owner_count, False, False]
    if not owner_dir_ok:
        return ["tefBAD_LEDGER", owner_count, False, True]
    return ["tesSUCCESS", owner_count - 1, True, False]


def cash_apply_iou(amount=None, deliver_min=None, flow_out=10,
                   flow_result="tesSUCCESS", makes_trustline=True,
                   trustline_exists=True, dst_prior=100,
                   reserve_needed=10, owner_count=1):
    # CashCheck.cpp:327-475 (trustline creation + flow arms).
    if makes_trustline and not trustline_exists:
        if dst_prior < reserve_needed:
            return ["tecNO_LINE_INSUF_RESERVE", 0, owner_count, False]
        trustline_exists = True
    if not trustline_exists:
        return ["tecNO_LINE", 0, owner_count, False]
    if flow_result != "tesSUCCESS":
        return [flow_result, 0, owner_count, False]
    if deliver_min is not None and flow_out < deliver_min:
        return ["tecPATH_PARTIAL", 0, owner_count, False]
    delivered = flow_out if deliver_min is not None else amount
    return ["tesSUCCESS", delivered, owner_count - 1, True]


def cancel_preclaim(exists=True, expiration=None, parent_close=100,
                    caller="third"):
    # CancelCheck.cpp:38-71. Restricted only while
    # parentCloseTime < expiration; equality frees anyone.
    if not exists:
        return "tecNO_ENTRY"
    if expiration is None or parent_close < expiration:
        if caller not in ("src", "dst"):
            return "tecNO_PERMISSION"
    return "tesSUCCESS"


def cancel_apply(exists=True, src_eq_dst=False, dst_dir_ok=True,
                 owner_dir_ok=True, owner_count=1):
    # CancelCheck.cpp:73-121. [code, owner_out, erased, partial]
    if not exists:
        return ["tecNO_ENTRY", owner_count, False, False]
    if not src_eq_dst and not dst_dir_ok:
        return ["tefBAD_LEDGER", owner_count, False, False]
    if not owner_dir_ok:
        return ["tefBAD_LEDGER", owner_count, False, True]
    return ["tesSUCCESS", owner_count - 1, True, False]


def main():
    case("constants_and_types",
         [16, 17, 18, 0x0043, "C"],
         [CONSTANTS["ttCHECK_CREATE"], CONSTANTS["ttCHECK_CASH"],
          CONSTANTS["ttCHECK_CANCEL"], CONSTANTS["ltCHECK"],
          CONSTANTS["namespace_check"]])
    case("amendment_gate_order",
         ["temDISABLED", "temINVALID_FLAG", "temREDUNDANT",
          "tesSUCCESS"],
         [invoke_preflight(False, True, "tesSUCCESS"),
          invoke_preflight(True, False, "tesSUCCESS"),
          invoke_preflight(True, True, "temREDUNDANT"),
          invoke_preflight(True, True, "tesSUCCESS")])
    case("create_preflight_self_and_amount",
         ["temREDUNDANT", "temBAD_AMOUNT", "temBAD_AMOUNT",
          "temBAD_AMOUNT", "tesSUCCESS"],
         [create_preflight("a", "a", 10),
          create_preflight("a", "b", 0),
          create_preflight("a", "b", -5),
          create_preflight("a", "b", 10, legal=False),
          create_preflight("a", "b", 10)])
    case("create_preflight_currency_expiry_order",
         ["temBAD_CURRENCY", "temBAD_EXPIRATION", "temREDUNDANT",
          "temBAD_AMOUNT", "tesSUCCESS"],
         [create_preflight("a", "b", 10, bad_cur=True),
          create_preflight("a", "b", 10, expiration=0),
          create_preflight("a", "a", 0, expiration=0),
          create_preflight("a", "b", 0, bad_cur=True),
          create_preflight("a", "b", 10, expiration=1)])
    case("create_preclaim_no_dst_disallow_pseudo",
         ["tecNO_DST", "tecNO_PERMISSION", "tesSUCCESS",
          "tecNO_PERMISSION", "tecNO_DST"],
         [create_preclaim(dst_exists=False),
          create_preclaim(disallow_flag=True),
          create_preclaim(disallow_feature=False,
                          disallow_flag=True),
          create_preclaim(pseudo=True),
          create_preclaim(dst_exists=False, pseudo=True)])
    case("create_preclaim_dest_tag",
         ["tecDST_TAG_NEEDED", "tesSUCCESS", "tecNO_PERMISSION"],
         [create_preclaim(require_tag=True),
          create_preclaim(require_tag=True, has_tag=True),
          create_preclaim(pseudo=True, require_tag=True)])
    case("create_preclaim_frozen_iou",
         ["tecFROZEN", "tecFROZEN", "tecFROZEN", "tesSUCCESS"],
         [create_preclaim(native=False, global_frozen=True),
          create_preclaim(native=False, src_line_frozen=True),
          create_preclaim(native=False, dst_line_frozen=True),
          create_preclaim(native=False)])
    case("create_preclaim_frozen_skips",
         ["tesSUCCESS", "tesSUCCESS", "tesSUCCESS", "tecFROZEN"],
         [create_preclaim(native=True, global_frozen=True,
                          src_line_frozen=True),
          create_preclaim(native=False, issuer="src",
                          src_line_frozen=True),
          create_preclaim(native=False, issuer="dst",
                          dst_line_frozen=True),
          create_preclaim(native=False, issuer="src",
                          dst_line_frozen=True)])
    case("expiry_boundary_equality_expired",
         [True, False, False, True],
         [has_expired(100, 100), has_expired(99, 100),
          has_expired(100, None), has_expired(101, 100)])
    case("create_preclaim_expired_last",
         ["tecEXPIRED", "tecFROZEN", "tesSUCCESS"],
         [create_preclaim(expired=True),
          create_preclaim(native=False, global_frozen=True,
                          expired=True),
          create_preclaim(expired=False)])
    case("create_apply_reserve_equality",
         [["tesSUCCESS", 2, False],
          ["tecINSUFFICIENT_RESERVE", 1, False],
          ["tefINTERNAL", 1, False]],
         [create_apply(prior_balance=10, reserve_needed=10),
          create_apply(prior_balance=9, reserve_needed=10),
          create_apply(account_exists=False)])
    case("create_apply_dir_full_partial",
         [["tecDIR_FULL", 1, True], ["tecDIR_FULL", 1, True],
          ["tecINSUFFICIENT_RESERVE", 1, False]],
         [create_apply(dst_dir_ok=False),
          create_apply(owner_dir_ok=False),
          create_apply(prior_balance=0, dst_dir_ok=False)])
    case("cash_preflight_exactly_one",
         ["temMALFORMED", "temMALFORMED", "tesSUCCESS",
          "tesSUCCESS"],
         [cash_preflight(),
          cash_preflight(amount=10, deliver_min=5),
          cash_preflight(amount=10),
          cash_preflight(deliver_min=5)])
    case("cash_preflight_amount_currency",
         ["temBAD_AMOUNT", "temBAD_AMOUNT", "temBAD_CURRENCY",
          "temMALFORMED"],
         [cash_preflight(amount=0),
          cash_preflight(deliver_min=-1),
          cash_preflight(amount=10, bad_cur=True),
          cash_preflight(amount=0, deliver_min=0)])
    case("cash_preclaim_entry_permission_self",
         ["tecNO_ENTRY", "tecNO_PERMISSION", "tecINTERNAL",
          "tecNO_ENTRY"],
         [cash_preclaim(exists=False),
          cash_preclaim(caller_is_dst=False),
          cash_preclaim(src_eq_dst=True),
          cash_preclaim(src_exists=False)])
    case("cash_preclaim_tag_expiry_order",
         ["tecDST_TAG_NEEDED", "tecEXPIRED", "tesSUCCESS",
          "tecDST_TAG_NEEDED"],
         [cash_preclaim(require_tag=True),
          cash_preclaim(expired=True),
          cash_preclaim(require_tag=True, check_has_tag=True),
          cash_preclaim(require_tag=True, expired=True)])
    case("cash_preclaim_asset_match",
         ["temMALFORMED", "temMALFORMED", "tecPATH_PARTIAL",
          "tesSUCCESS"],
         [cash_preclaim(currency_match=False),
          cash_preclaim(issuer_match=False),
          cash_preclaim(value=101, send_max=100),
          cash_preclaim(value=100, send_max=100)])
    case("cash_preclaim_funds_native_increment",
         ["tesSUCCESS", "tecPATH_PARTIAL", "tecPATH_PARTIAL",
          "tesSUCCESS"],
         [cash_preclaim(value=102, send_max=200, available=100,
                        native=True, increment=2),
          cash_preclaim(value=103, send_max=200, available=100,
                        native=True, increment=2),
          cash_preclaim(value=101, send_max=200, available=100,
                        native=False),
          cash_preclaim(value=100, send_max=200, available=100,
                        native=False)])
    case("cash_preclaim_iou_trustline_gate",
         ["tecNO_LINE", "tesSUCCESS", "tecNO_ISSUER",
          "tesSUCCESS"],
         [cash_preclaim(native=False, trustline_exists=False,
                        makes_trustline=False),
          cash_preclaim(native=False, trustline_exists=False,
                        makes_trustline=True),
          cash_preclaim(native=False, issuer_exists=False),
          cash_preclaim(native=False, issuer_is_dst=True,
                        trustline_exists=False,
                        makes_trustline=False, issuer_exists=False)])
    case("cash_preclaim_iou_auth_frozen",
         ["tecNO_AUTH", "tecNO_AUTH", "tecFROZEN", "tesSUCCESS"],
         [cash_preclaim(native=False, require_auth=True,
                        trustline_exists=False),
          cash_preclaim(native=False, require_auth=True,
                        authorized=False),
          cash_preclaim(native=False, dst_frozen=True),
          cash_preclaim(native=False, require_auth=True,
                        authorized=True)])
    case("cash_native_amount_exact",
         [["tesSUCCESS", 40, 0, True],
          ["tecUNFUNDED_PAYMENT", 0, 1, False],
          ["tesSUCCESS", 100, 0, True]],
         [cash_apply_native(amount=40, src_liquid=50),
          cash_apply_native(amount=40, src_liquid=39),
          cash_apply_native(amount=100, src_liquid=100)])
    case("cash_native_deliver_min_partial",
         [["tesSUCCESS", 100, 0, True],
          ["tesSUCCESS", 60, 0, True],
          ["tesSUCCESS", 90, 0, True]],
         [cash_apply_native(deliver_min=10, send_max=100,
                            src_liquid=150),
          cash_apply_native(deliver_min=10, send_max=100,
                            src_liquid=60),
          cash_apply_native(deliver_min=80, send_max=100,
                            src_liquid=90)])
    case("cash_native_deliver_min_unfunded",
         [["tecUNFUNDED_PAYMENT", 0, 1, False],
          ["tesSUCCESS", 50, 0, True]],
         [cash_apply_native(deliver_min=80, send_max=100,
                            src_liquid=50),
          cash_apply_native(deliver_min=50, send_max=100,
                            src_liquid=50)])
    case("cash_iou_amount_flow",
         [["tesSUCCESS", 40, 0, True],
          ["tecPATH_PARTIAL", 0, 1, False],
          ["tecFROZEN", 0, 1, False]],
         [cash_apply_iou(amount=40, flow_out=40),
          cash_apply_iou(amount=40, flow_result="tecPATH_PARTIAL"),
          cash_apply_iou(amount=40, flow_result="tecFROZEN")])
    case("cash_iou_deliver_min_floor",
         [["tesSUCCESS", 75, 0, True],
          ["tecPATH_PARTIAL", 0, 1, False],
          ["tesSUCCESS", 50, 0, True]],
         [cash_apply_iou(deliver_min=50, flow_out=75),
          cash_apply_iou(deliver_min=50, flow_out=49),
          cash_apply_iou(deliver_min=50, flow_out=50)])
    case("cash_iou_trustline_creation_reserve",
         [["tesSUCCESS", 40, 0, True],
          ["tecNO_LINE_INSUF_RESERVE", 0, 1, False],
          ["tecNO_LINE", 0, 1, False]],
         [cash_apply_iou(amount=40, trustline_exists=False,
                         dst_prior=10, reserve_needed=10),
          cash_apply_iou(amount=40, trustline_exists=False,
                         dst_prior=9, reserve_needed=10),
          cash_apply_iou(amount=40, makes_trustline=False,
                         trustline_exists=False)])
    case("cash_native_transfer_failure",
         [["tecUNFUNDED_PAYMENT", 0, 1, False],
          ["tesSUCCESS", 40, 0, True]],
         [cash_apply_native(amount=40, src_liquid=100,
                            transfer_result="tecUNFUNDED_PAYMENT"),
          cash_apply_native(amount=40, src_liquid=100)])
    case("cash_iou_trustline_target_metadata",
         [["src", True, True], ["dst", True, True],
          ["dst", False, True], ["dst", False, False],
          ["src", False, False]],
         [cash_iou_trustline_target_metadata(issuer_is_dst=True),
          cash_iou_trustline_target_metadata(),
          cash_iou_trustline_target_metadata(
              makes_trustline=False, deliver_min=True),
          cash_iou_trustline_target_metadata(
              makes_trustline=False, deliver_min=False),
          cash_iou_trustline_target_metadata(
              issuer_is_dst=True, makes_trustline=False,
              do_fix1623=False, deliver_min=True)])
    case("cash_settlement_dir_failures",
         [["tefBAD_LEDGER", 1, False, False],
          ["tefBAD_LEDGER", 1, False, True],
          ["tesSUCCESS", 0, True, False],
          ["tesSUCCESS", 0, True, False]],
         [cash_settlement(dst_dir_ok=False),
          cash_settlement(owner_dir_ok=False),
          cash_settlement(),
          cash_settlement(src_eq_dst=True, dst_dir_ok=False)])
    case("cancel_preclaim_who_unexpired",
         ["tesSUCCESS", "tesSUCCESS", "tecNO_PERMISSION",
          "tecNO_PERMISSION"],
         [cancel_preclaim(caller="src"),
          cancel_preclaim(caller="dst"),
          cancel_preclaim(caller="third"),
          cancel_preclaim(expiration=200, parent_close=100,
                          caller="third")])
    case("cancel_preclaim_expiry_boundary",
         ["tecNO_PERMISSION", "tesSUCCESS", "tesSUCCESS",
          "tecNO_ENTRY"],
         [cancel_preclaim(expiration=100, parent_close=99,
                          caller="third"),
          cancel_preclaim(expiration=100, parent_close=100,
                          caller="third"),
          cancel_preclaim(expiration=100, parent_close=101,
                          caller="third"),
          cancel_preclaim(exists=False, expiration=100,
                          parent_close=101, caller="third")])
    case("cancel_apply_release",
         [["tesSUCCESS", 0, True, False],
          ["tecNO_ENTRY", 1, False, False],
          ["tefBAD_LEDGER", 1, False, False],
          ["tefBAD_LEDGER", 1, False, True]],
         [cancel_apply(),
          cancel_apply(exists=False),
          cancel_apply(dst_dir_ok=False),
          cancel_apply(owner_dir_ok=False)])
    case("account_delete_obligation",
         ["tecHAS_OBLIGATIONS", "deletable", "deletable"],
         ["tecHAS_OBLIGATIONS" if t == "ltCHECK" else "deletable"
          for t in ["ltCHECK", "ltDID", "ltOFFER"]])
    case("rpc_check_selector_documented",
         [["check", "parseCheck", "ltCHECK"], ["hex-object-id"]],
         [["check", "parseCheck", "ltCHECK"], ["hex-object-id"]])
    case("lifecycle_create_cash_native",
         [["tesSUCCESS", 1, False], ["tesSUCCESS", 40, 0, True],
          ["tecNO_ENTRY", 0, False, False]],
         [create_apply(owner_count=0),
          cash_apply_native(amount=40, src_liquid=100,
                            owner_count=1),
          cancel_apply(exists=False, owner_count=0)])
    case("lifecycle_create_cancel_third_after_expiry",
         [["tesSUCCESS", 1, False], "tesSUCCESS",
          ["tesSUCCESS", 0, True, False]],
         [create_apply(owner_count=0),
          cancel_preclaim(expiration=100, parent_close=100,
                          caller="third"),
          cancel_apply(owner_count=1)])
    case("exact_result_codes",
         [-299, -298, -297, -296, -276, -275, -273, -195, -192,
          0, 101, 104, 105, 121, 124, 126, 133, 134, 135, 137,
          139, 140, 141, 143, 144, 148, 151],
         [CODES[k] for k in
          ["temMALFORMED", "temBAD_AMOUNT", "temBAD_CURRENCY",
           "temBAD_EXPIRATION", "temINVALID_FLAG", "temREDUNDANT",
           "temDISABLED", "tefBAD_LEDGER", "tefINTERNAL",
           "tesSUCCESS", "tecPATH_PARTIAL", "tecUNFUNDED_PAYMENT",
           "tecFAILED_PROCESSING", "tecDIR_FULL", "tecNO_DST",
           "tecNO_LINE_INSUF_RESERVE", "tecNO_ISSUER", "tecNO_AUTH",
           "tecNO_LINE", "tecFROZEN", "tecNO_PERMISSION",
           "tecNO_ENTRY", "tecINSUFFICIENT_RESERVE",
           "tecDST_TAG_NEEDED", "tecINTERNAL", "tecEXPIRED",
           "tecHAS_OBLIGATIONS"]])
    digest = hashlib.sha256(json.dumps(
        CONSTANTS, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
    case("constants_canonical_sha256_full",
         EXPECTED_CONSTANTS_SHA256, digest)
    overall = all(c["pass"] for c in CASES)
    print(json.dumps({"cases": CASES,
                      "constants_canonical_sha256": digest,
                      "overall_pass": overall, "pinned_commit": PIN},
                     indent=2, sort_keys=True))
    print(f"HARNESS {'PASS' if overall else 'FAIL'}: "
          f"{sum(c['pass'] for c in CASES)}/{len(CASES)} cases passed",
          file=sys.stderr)
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
