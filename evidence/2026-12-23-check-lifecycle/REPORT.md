# Postfiatd check lifecycle: source-traced evidence

Pinned upstream: postfiatorg/postfiatd
`0085a1ff885d6a446369cf73a4430f75af22be55`. All file:line
citations below were verified by grep/direct reads on a local
checkout of that commit. Labels: [FAKTA] verified in source,
[ESTIMASI] modelled/reported number, [ANALISIS] interpretation.
Harness: `harness/model.py`, 38 cases, synthetic stdlib model;
it does not execute postfiatd code or observe any ledger.

## S1. Types, entry, generic gate

[FAKTA] ttCHECK_CREATE 16, ttCHECK_CASH 17, ttCHECK_CANCEL 18,
all Delegation::delegatable, featureChecks, noPriv
(include/xrpl/protocol/detail/transactions.macro:248-286).
Tx names are CheckCreate/CheckCash/CheckCancel; classes are
CreateCheck/CashCheck/CancelCheck with aliases in the headers.
Create fields: sfDestination+sfSendMax required,
sfExpiration/sfDestinationTag/sfInvoiceID optional. Cash:
sfCheckID required, sfAmount/sfDeliverMin optional (exactly
one enforced in preflight, S4). Cancel: sfCheckID required.
[FAKTA] featureChecks, featureCheckCashMakesTrustLine and
featureDisallowIncoming are Supported::yes, DefaultYes
(features.macro:92,98,123); activation on any live network is
not claimed here.
[FAKTA] ltCHECK 0x0043 entry (ledger_entries.macro:61-74):
sfAccount/sfDestination/sfSendMax/sfSequence/sfOwnerNode/
sfDestinationNode/sfPreviousTxnID/sfPreviousTxnLgrSeq
soeREQUIRED; sfExpiration/sfInvoiceID/sfSourceTag/
sfDestinationTag soeOPTIONAL; no soeDEFAULT.
[FAKTA] Check keylet is indexHash(namespace 'C', account, seq)
(src/libxrpl/protocol/Indexes.cpp:80,338-341); by-ID keylet is
the ID verbatim (include/xrpl/protocol/Indexes.h:182-186).
Seq is tx.getSeqValue(), i.e. sequence or ticket
(CreateCheck.cpp:175-178), so a ticket-created check stores the
ticket sequence in sfSequence [ANALISIS from getSeqValue].
[FAKTA] Generic preflight order: tx-type feature,
checkExtraFeatures, preflight1, specific preflight, preflight2,
preflightSigValidated (Transactor.h:410-435), temDISABLED
first. None of the three transactors overrides
checkExtraFeatures or getFlagsMask (headers declare only
preflight/preclaim/doApply), so base checkExtraFeatures=true
(Transactor.h:375-379) and only universal flags pass; other
flag bits are temINVALID_FLAG in preflight1 [ANALISIS from
override absence, as in prior packs].

## S2. CreateCheck preflight and preclaim

[FAKTA] Preflight order (CreateCheck.cpp:31-67): destination
== account -> temREDUNDANT; SendMax not legal-net or
signum <= 0 -> temBAD_AMOUNT; badCurrency -> temBAD_CURRENCY;
present sfExpiration == 0 -> temBAD_EXPIRATION. No upper bound
on expiration and no balance check at creation [ANALISIS:
creation does not escrow funds; the check is only a claim
against future balance, see S4 funds check at cash time].
[FAKTA] Preclaim order (CreateCheck.cpp:69-155): destination
missing -> tecNO_DST; featureDisallowIncoming on and
lsfDisallowIncomingCheck set -> tecNO_PERMISSION (with the
feature off the flag is ignored); pseudo-account destination
-> tecNO_PERMISSION (not amendment-gated, comment 87-92);
lsfRequireDestTag without sfDestinationTag ->
tecDST_TAG_NEEDED; then non-native freeze checks; then
already-expired -> tecEXPIRED.
[FAKTA] Freeze checks (102-148) run only for non-native
SendMax: global freeze of issuer -> tecFROZEN; source trustline
frozen by issuer -> tecFROZEN (skipped when issuer == source;
a missing source trustline is explicitly allowed, comment
116-117); destination trustline frozen -> tecFROZEN (skipped
when issuer == destination). No require-auth check on either
side at creation [ANALISIS from absence in 69-155].
[FAKTA] Expiry uses hasExpired: parentCloseTime >= expiration,
so equality is already expired (src/libxrpl/ledger/View.cpp:
175-182). This differs from the strict-> credential expiry in
the credentials pack [ANALISIS, cross-pack comparison].

## S3. CreateCheck doApply: reserve and directories

[FAKTA] Missing creator account -> tefINTERNAL (160-162).
Reserve: prior balance must cover
accountReserve(ownerCount+1), equality passes, else
tecINSUFFICIENT_RESERVE (164-173); prior balance is used so
fees may dip into reserve (comment 164-166). Only the creator
pays reserve; destination owner count does not change
[ANALISIS from single adjustOwnerCount at 233].
[FAKTA] Entry fields copied from tx: account, destination,
sequence, SendMax, and optional source/destination tags,
invoice ID, expiration when present (181-193). Insert happens
before directory linking: destination dirInsert failure ->
tecDIR_FULL, then owner dirInsert failure -> tecDIR_FULL
(200-231), both after insert (195), so the model flags partial
mutation; owner count +1 only on full success (233).
[FAKTA] No SendMax funds are locked or moved at creation; the
same balance can back many checks [ANALISIS from absence of
any transfer/escrow in 157-235].

## S4. CashCheck preflight and preclaim

[FAKTA] Preflight (CashCheck.cpp:35-66): exactly one of
sfAmount/sfDeliverMin, both or neither -> temMALFORMED; the
chosen value illegal-net or <= 0 -> temBAD_AMOUNT;
badCurrency -> temBAD_CURRENCY.
[FAKTA] Preclaim order (68-238): check missing -> tecNO_ENTRY;
caller != check destination -> tecNO_PERMISSION; source ==
destination -> tecINTERNAL (defensive, creation already
rejects self-checks); source or destination account missing
-> tecNO_ENTRY; destination now requires dest tag but check
has none -> tecDST_TAG_NEEDED; expired (hasExpired, equality
expired) -> tecEXPIRED; currency mismatch -> temMALFORMED;
issuer mismatch -> temMALFORMED; value > SendMax ->
tecPATH_PARTIAL. DeliverMin above SendMax therefore fails
here as tecPATH_PARTIAL, not in preflight [ANALISIS].
[FAKTA] Funds: value must be <= accountFunds(source, value,
fhZERO_IF_FROZEN), with one reserve increment added back for
native value because cashing releases the check reserve
(150-173); frozen funds count as zero. Above funds ->
tecPATH_PARTIAL. This is a preclaim snapshot; doApply can
still fail tecUNFUNDED_PAYMENT for native (S5) [ANALISIS].
[FAKTA] IOU destination checks (175-235), skipped for native
and when issuer == destination (issuer can always accept own
currency): no destination trustline and
featureCheckCashMakesTrustLine off -> tecNO_LINE; issuer
account missing -> tecNO_ISSUER; issuer lsfRequireAuth and
(no trustline or not authorized) -> tecNO_AUTH; destination
trustline frozen -> tecFROZEN. Source-side freeze is not
rechecked because fhZERO_IF_FROZEN already excluded frozen
funds (comment 224-226).
[FAKTA] No MPT-specific branch exists in any of the three
transactors; a non-native SendMax follows the IOU trustline
path exactly as written [ANALISIS from full reads]. Whether
an MPT-issued SendMax can be constructed/serialized is
documented-only, not modelled.

## S5. CashCheck doApply: native and IOU settlement

[FAKTA] Missing check/account in doApply ->
tecFAILED_PROCESSING (247-265, defensive).
[FAKTA] Native: srcLiquid = xrpLiquid(source, -1) credits the
released check reserve (288-296). Amount delivers exactly
Amount; DeliverMin delivers
max(deliverMin, min(sendMax, srcLiquid)) — i.e. as much as
possible up to SendMax, but at least DeliverMin is demanded
(298-302). srcLiquid < deliver -> tecUNFUNDED_PAYMENT, so a
DeliverMin above liquid fails even though preclaim passed
against available+increment [ANALISIS: the two snapshots use
different fund definitions]. transferXRP result propagates.
fix1623 gates DeliveredAmount metadata for DeliverMin
(314-316), metadata only. transferXRP failure propagates
its TER and the check is not deleted (318-325).
[FAKTA] IOU: Amount flows exactly Amount; DeliverMin flows
with partial-payment=true, owner-pays-transfer-fee, default
path, sendMax cap, deliver target cMaxValue/2 (327-475).
flow failure propagates its TER; flow output < DeliverMin ->
tecPATH_PARTIAL (455-463). Partial delivery between
DeliverMin and SendMax is therefore normal, and transfer-fee
/quality rounding inside flow() is documented-only here
[ANALISIS]. No domain argument is passed (std::nullopt,
comment "check does not support domain", 446).
[FAKTA] Trustline creation (featureCheckCashMakesTrustLine,
341-431): the line's truster is src when issuer == destination
(account_), else destination (344), so issuer==destination
creates the src-issuer line, not a destination line. If the
needed line is missing, the destination/casher prior balance
must cover accountReserve(ownerCount+1) regardless of truster,
equality passes, else tecNO_LINE_INSUF_RESERVE (360-370);
line created via trustCreate with zero limit, noRipple from
destination lsfDefaultRipple (377-396). The limit tweak to
max during flow, restored by scope_exit, applies only when
featureCheckCashMakesTrustLine is on (414-431); with it off
the saved limit stands. A missing line at the peek is
tecNO_LINE (410-412). DeliveredAmount metadata: set in all
IOU cases when the feature is on (469-472); with it off, set
only for DeliverMin under fix1623 (464-466).
[FAKTA] Settlement deletes the check: destination dirRemove
failure -> tefBAD_LEDGER, owner dirRemove failure ->
tefBAD_LEDGER, creator owner count -1, erase, sandbox apply
(478-513). A partially cashed check is still fully deleted;
there is no remainder check [ANALISIS from unconditional
erase]. Self-cash would skip transfer but still delete
(267-276 comment; unreachable via preclaim tecINTERNAL).

## S6. CancelCheck

[FAKTA] Preflight always tesSUCCESS (CancelCheck.cpp:32-36).
Preclaim: check missing -> tecNO_ENTRY (41-46). While
unexpired — no expiration, or parentCloseTime < expiration —
only creator or destination may cancel, else
tecNO_PERMISSION (56-69). At parentCloseTime == expiration
the check is expired (hasExpired >=) and anyone may cancel;
the two boundaries are complementary [ANALISIS].
[FAKTA] doApply: missing -> tecNO_ENTRY; destination
dirRemove failure -> tefBAD_LEDGER; owner dirRemove failure
-> tefBAD_LEDGER (destination link already removed, model
flags partial); creator owner count -1; erase (73-121).
Cancelling never moves the SendMax funds, which were never
locked [ANALISIS, see S3].

## S7. Account deletion, RPC, invariant

[FAKTA] ltCHECK is absent from nonObligationDeleter
(DeleteAccount.cpp:201-226), so a check in the owner
directory is an account-deletion obligation
(tecHAS_OBLIGATIONS) for the creator; the destination-side
directory link is in the destination's directory, so it
likewise blocks destination deletion until cashed/cancelled
[ANALISIS from directory placement S3 + default obligation].
[FAKTA] RPC parseCheck accepts only a hex object ID
(src/xrpld/rpc/handlers/LedgerEntry.cpp:138-142), wired as
the `check` selector via X-macro token-pasting
(LedgerEntry.cpp:757-766 over ledger_entries.macro:61). No
{account, seq} object form exists for checks, unlike
permissioned domains [ANALISIS, cross-pack].
[FAKTA] No ltCHECK/ValidCheck invariant exists at the pin,
but checks are not invariant-free: ValidAMM::finalize routes
ttCHECK_CASH (with ttOFFER_CREATE/ttPAYMENT) to finalizeDEX
(InvariantCheck.cpp:2236-2239), documented-only here.
Metadata threading: fixCheckThreading gates threading a
check's sfDestination in ApplyStateTable (687-691); with it
on, destination is threaded like sfAccount (693-695),
documented-only.

## S8. Result codes

[FAKTA] Exact TER values counted from enum anchors in
include/xrpl/protocol/TER.h (tesSUCCESS=0 at :244):
temMALFORMED -299, temBAD_AMOUNT -298, temBAD_CURRENCY -297,
temBAD_EXPIRATION -296, temINVALID_FLAG -276, temREDUNDANT
-275, temDISABLED -273, tefBAD_LEDGER -195, tefINTERNAL -192,
tesSUCCESS 0, tecPATH_PARTIAL 101, tecUNFUNDED_PAYMENT 104,
tecFAILED_PROCESSING 105, tecDIR_FULL 121, tecNO_DST 124,
tecNO_LINE_INSUF_RESERVE 126, tecNO_ISSUER 133, tecNO_AUTH
134, tecNO_LINE 135, tecFROZEN 137, tecNO_PERMISSION 139,
tecNO_ENTRY 140, tecINSUFFICIENT_RESERVE 141,
tecDST_TAG_NEEDED 143, tecINTERNAL 144, tecEXPIRED 148,
tecHAS_OBLIGATIONS 151. Literal table, documented-only.

## What this does not prove

- No live-network behaviour: amendment activation, reserve
  amounts, close times and balances are inputs, not observed.
- isLegalNet/badCurrency amount legality, STAmount
  serialization, accountFunds/xrpLiquid internals, flow()
  pathing/quality/transfer-fee arithmetic, transferXRP and
  trustCreate internals: documented-only, modelled as inputs.
- Keylet hashing (indexHash) and directory page mechanics
  beyond insert/remove success: not reproduced.
- Delegation/signature authorization, generic invariants,
  RPC dispatch beyond parseCheck wiring: documented-only.
- MPT-denominated SendMax constructibility: no MPT branch in
  the transactors; not modelled either way.
- Failure-state owner counts assume non-commit except flagged
  partial directory mutations [ANALISIS assumption, stated].
