#!/usr/bin/env python3
"""Independent reference model for plan 005 vectors.

Implements ord's existing-inscription transfer rule (ord 0.24.2
src/index/updater/inscription_updater.rs, index_inscriptions): an inscription
at input offset k of input i moves to absolute offset sum(values of inputs
before i) + k and lands in the output whose cumulative value range contains it;
offsets at or beyond total output value go to fees. New envelopes only add
inscriptions (at the first sat of their input, or at `pointer` when it is below
total output value). Uses no Core, Singularity or ord code.

Usage: python3 -I reference_model.py catalog.json > results.json
"""
import json
import sys

MAX_ANCESTORS = 25          # Bitcoin Core default ancestor-count limit
MAX_ANCESTOR_VBYTES = 101_000  # Bitcoin Core default ancestor-size limit (vB)


class Refuse(Exception):
    def __init__(self, code, detail=""):
        super().__init__(code)
        self.code, self.detail = code, detail


def output_key(txid, vout):
    return f"{txid}:{vout}"


def place(offset, outputs):
    """Return (vout, offset_in_output, op_return) or None when the sat goes to fees."""
    start = 0
    for vout, out in enumerate(outputs):
        end = start + out["value"]
        if offset < end:
            return vout, offset - start, out.get("kind") == "op_return"
        start = end
    return None


def build_closure(case):
    """Validate and order the unconfirmed ancestor set (full input closure)."""
    roots = {r["outpoint"]: r for r in case["confirmed_outputs"]}
    txs = {t["txid"]: t for t in case["unconfirmed"]}
    if len(txs) != len(case["unconfirmed"]):
        raise Refuse("evidence_inconsistent", "duplicate txid")
    if len(txs) > case.get("max_ancestors", MAX_ANCESTORS):
        raise Refuse("parent_resource_limit", f"{len(txs)} unconfirmed ancestors")
    if sum(t.get("vbytes", 200) for t in txs.values()) > MAX_ANCESTOR_VBYTES:
        raise Refuse("parent_resource_limit", "ancestor size")
    spent = {}
    for t in list(txs.values()) + [case["purchase"]]:
        if t.get("bytes_hash_matches_txid", True) is False:
            raise Refuse("parent_identity_mismatch", t["txid"])
        for op in t["inputs"]:
            if op in spent:
                raise Refuse("evidence_inconsistent", f"{op} spent twice in closure")
            spent[op] = t["txid"]
            txid, vout = op.rsplit(":", 1)
            if op in roots:
                continue
            if txid in txs:
                if int(vout) >= len(txs[txid]["outputs"]):
                    raise Refuse("prevout_mismatch", op)
                continue
            if txid in case.get("own_unconfirmed", []):
                continue
            raise Refuse("parent_unavailable", op)
    # Topological order; refuse cycles.
    order, state = [], {}

    def visit(txid):
        if state.get(txid) == "done":
            return
        if state.get(txid) == "visiting":
            raise Refuse("evidence_inconsistent", "cycle")
        state[txid] = "visiting"
        for op in txs[txid]["inputs"]:
            parent = op.rsplit(":", 1)[0]
            if parent in txs:
                visit(parent)
        state[txid] = "done"
        order.append(txid)

    for txid in txs:
        visit(txid)
    return roots, txs, order


def value_of(op, roots, txs):
    if op in roots:
        return roots[op]["value"]
    txid, vout = op.rsplit(":", 1)
    return txs[txid]["outputs"][int(vout)]["value"]


def run_tx(tx, holdings, roots, txs, variant):
    """Move known inscriptions through tx; return possible-unindexed flags per output."""
    total_in, floating, unknown_in = 0, [], False
    for op in tx["inputs"]:
        for ins_id, k in holdings.get(op, {}).get("inscriptions", []):
            floating.append((total_in + k, ins_id))
        unknown_in |= holdings.get(op, {}).get("possible_unindexed", False)
        total_in += value_of(op, roots, txs)
    total_out = sum(o["value"] for o in tx["outputs"])
    if total_out > total_in:
        raise Refuse("evidence_inconsistent", f"{tx['txid']} creates value")
    witness = tx.get("witness_variants", {}).get(variant.get(tx["txid"], "w0") if isinstance(variant, dict) else variant, {})
    adds_unknown = bool(witness.get("envelopes")) or tx.get("runestone", False)
    new = []
    starts, acc = [], 0
    for op in tx["inputs"]:
        starts.append(acc)
        acc += value_of(op, roots, txs)
    for env in witness.get("envelopes", []):
        pointer = env.get("pointer")
        offset = pointer if pointer is not None and pointer < total_out else starts[env["input"]]
        new.append(offset)
    result = {}
    for vout, out in enumerate(tx["outputs"]):
        result[output_key(tx["txid"], vout)] = {"inscriptions": [], "possible_unindexed": unknown_in or adds_unknown,
                                                  "op_return": out.get("kind") == "op_return"}
    fees = []
    for offset, ins_id in sorted(floating, key=lambda x: x[0]):
        spot = place(offset, tx["outputs"])
        if spot is None:
            fees.append(ins_id)
        else:
            vout, k, _ = spot
            result[output_key(tx["txid"], vout)]["inscriptions"].append((ins_id, k))
    new_spots = [place(o, tx["outputs"]) for o in new]
    return result, fees, new_spots


def evaluate(case, variant):
    roots, txs, order = build_closure(case)
    named = case["named_inscription"]
    if named["created_in"] != "confirmed":
        raise Refuse("named_inscription_unconfirmed", "creation must be confirmed and indexed")
    root = roots.get(named["outpoint"])
    if root is None or named["id"] not in [i for i, _ in root.get("inscriptions", [])]:
        raise Refuse("asset_identity_unverified", "named inscription not at its indexed root")
    if case["ord_height"] < root["height"] or case["ord_height"] < case["chain_height"]:
        raise Refuse("indexer_stale")
    if case.get("tip_hash_changed", False):
        raise Refuse("chain_mismatch")
    holdings = {op: {"inscriptions": [tuple(x) for x in r.get("inscriptions", [])],
                     "possible_unindexed": False} for op, r in roots.items()}
    for txid in order:
        out, fees, _ = run_tx(txs[txid], holdings, roots, txs, variant)
        holdings.update(out)
        if named["id"] in fees:
            raise Refuse("asset_preservation_failed", f"named inscription sent to fees in {txid}")
        for op, h in out.items():
            if h["op_return"] and any(i == named["id"] for i, _ in h["inscriptions"]):
                raise Refuse("asset_preservation_failed", f"named inscription burned to OP_RETURN in {txid}")
    purchase = case["purchase"]
    carrier = next((op for op in purchase["inputs"]
                    if any(i == named["id"] for i, _ in holdings.get(op, {}).get("inscriptions", []))), None)
    if carrier is None:
        raise Refuse("asset_identity_unverified", "named inscription is not in any purchase input")
    for op in purchase["inputs"]:
        if op in purchase.get("wallet_inputs", []) and op not in case.get("classified_wallet_inputs", purchase.get("wallet_inputs", [])):
            raise Refuse("wallet_input_unclassified", op)
    out, fees, _ = run_tx({**purchase, "witness_variants": {}}, holdings, roots, txs, variant)
    if named["id"] in fees:
        raise Refuse("asset_preservation_failed", "purchase sends named inscription to fees")
    dest = next(((op, k) for op, h in out.items() for i, k in h["inscriptions"] if i == named["id"]), None)
    vout = int(dest[0].rsplit(":", 1)[1])
    if not purchase["outputs"][vout].get("wallet_owned"):
        raise Refuse("asset_destination_not_owned")
    # Full postage: every sat of the carrier input must land in wallet-owned outputs.
    start = 0
    for op in purchase["inputs"]:
        v = value_of(op, roots, txs)
        if op == carrier:
            lo, hi = start, start + v
        start += v
    acc = 0
    for o in purchase["outputs"]:
        a, b = acc, acc + o["value"]
        if min(hi, b) > max(lo, a) and not o.get("wallet_owned"):
            raise Refuse("postage_not_preserved")
        acc = b
    if sum(o["value"] for o in purchase["outputs"]) < hi and hi > acc:
        raise Refuse("postage_not_preserved", "postage reaches fees")
    wallet_outputs_possible_unindexed = sorted(
        op for op, h in out.items()
        if purchase["outputs"][int(op.rsplit(":", 1)[1])].get("wallet_owned") and h["possible_unindexed"])
    return {
        "decision": "deliverable",
        "named_destination": {"outpoint": dest[0], "offset": dest[1]},
        "carrier_input": carrier,
        "wallet_outputs_possible_unindexed": wallet_outputs_possible_unindexed,
        "foreign_assets_to_fees": [i for i in fees if i != named["id"]],
    }


def check_case(case, evaluator=evaluate):
    """Score every independent witness combination, not only a common w0 label."""
    import itertools
    choices = [(t["txid"], sorted(set(t.get("witness_variants", {})) | {"w0"}))
               for t in case["unconfirmed"]]
    count = 1
    for _, names in choices:
        count *= len(names)
    if count > 256:
        return {"id": case["id"], "pass": False, "error": "too_many_test_variants"}
    outcomes, expected_ok = {}, True
    for names in itertools.product(*(names for _, names in choices)):
        variant = dict(zip((txid for txid, _ in choices), names))
        label = ",".join(f"{txid}={name}" for txid, name in variant.items()) or "w0"
        try:
            result = evaluator(case, variant)
        except Refuse as refusal:
            result = {"decision": "refuse", "code": refusal.code, "detail": refusal.detail}
        expected = dict(case["expected"])
        expected.update(case.get("expected_variants", {}).get(label, {}))
        expected_ok &= all(result.get(k) == value for k, value in expected.items())
        outcomes[label] = result
    claims = {json.dumps({k: result.get(k) for k in
              ("decision", "code", "named_destination", "carrier_input", "foreign_assets_to_fees")}, sort_keys=True)
              for result in outcomes.values()}
    independent = len(claims) == 1
    return {"id": case["id"], "pass": bool(expected_ok and independent),
            "expected_match": bool(expected_ok), "witness_independent_claim": independent,
            "observed": outcomes}


def main():
    catalog = json.load(open(sys.argv[1]))
    results = [check_case(case) for case in catalog["cases"]]
    passed = sum(result["pass"] for result in results)
    json.dump({"model": "plan-005-reference-model-v2", "ord_rule_source": "ord 0.27.1 inscription_updater.rs",
               "results": results, "passed": passed, "total": len(results)}, sys.stdout, indent=1)
    print()
    return 0 if results and passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
