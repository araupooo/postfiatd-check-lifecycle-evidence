#!/usr/bin/env bash
# Fetch postfiatd at the pinned commit, verify HEAD, and grep anchor
# symbols as spot checks. The greps below are anchors only: they do
# not verify every line cited in REPORT.md.
set -euo pipefail
PIN=0085a1ff885d6a446369cf73a4430f75af22be55
WORK="$(mktemp -d)"
echo "+ git init $WORK && cd $WORK"
git init -q "$WORK" && cd "$WORK"
echo "+ git remote add origin https://github.com/postfiatorg/postfiatd.git"
git remote add origin https://github.com/postfiatorg/postfiatd.git
echo "+ git fetch --depth 1 origin $PIN"
git fetch -q --depth 1 origin "$PIN"
echo "+ git checkout FETCH_HEAD"
git checkout -q FETCH_HEAD
echo "+ git rev-parse HEAD"
HEAD_SHA="$(git rev-parse HEAD)"
echo "$HEAD_SHA"
test "$HEAD_SHA" = "$PIN"
echo "PIN VERIFIED: HEAD == $PIN"
echo "+ grep -n ttCHECK_CREATE include/xrpl/protocol/detail/transactions.macro"
grep -n "ttCHECK_CREATE" include/xrpl/protocol/detail/transactions.macro
echo "+ grep -n ltCHECK include/xrpl/protocol/detail/ledger_entries.macro"
grep -n "ltCHECK" include/xrpl/protocol/detail/ledger_entries.macro
echo "+ grep -n CreateCheck::preflight src/xrpld/app/tx/detail/CreateCheck.cpp"
grep -n "CreateCheck::preflight" src/xrpld/app/tx/detail/CreateCheck.cpp
echo "+ grep -n CashCheck::preclaim src/xrpld/app/tx/detail/CashCheck.cpp"
grep -n "CashCheck::preclaim" src/xrpld/app/tx/detail/CashCheck.cpp
echo "+ grep -n CancelCheck::preclaim src/xrpld/app/tx/detail/CancelCheck.cpp"
grep -n "CancelCheck::preclaim" src/xrpld/app/tx/detail/CancelCheck.cpp
echo "+ grep -n hasExpired src/libxrpl/ledger/View.cpp"
grep -n "hasExpired" src/libxrpl/ledger/View.cpp
echo "+ grep -n parseCheck src/xrpld/rpc/handlers/LedgerEntry.cpp"
grep -n "parseCheck" src/xrpld/rpc/handlers/LedgerEntry.cpp
echo "+ grep -n tecPATH_PARTIAL include/xrpl/protocol/TER.h"
grep -n "tecPATH_PARTIAL" include/xrpl/protocol/TER.h
echo "UPSTREAM PIN CHECK PASS"
