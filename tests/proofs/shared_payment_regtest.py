#!/usr/bin/env python3
"""Independent consensus check for shared-payment recovery signatures.

Creates only an isolated, network-disabled regtest node and disposable wallet.
Bitcoin Core signs synthetic coins; no Zinc seed, browser or live backend is used.
Usage: python3 -I shared_payment_regtest.py <fresh-result.json>
"""
import json
import secrets
import struct
import subprocess
import sys
import time
from pathlib import Path

IMAGE = "lncm/bitcoind@sha256:1d335a5adbfac6d66cee20b62b339385819dc75f8cb60c6c5773922cec4c25ef"
OWNER = "zinc-commitment-proof-" + secrets.token_hex(6)
RPC = ["-regtest", "-rpcuser=synthetic-proof", "-rpcpassword=synthetic-proof"]
RESULT = Path(sys.argv[1])
if RESULT.exists():
    raise SystemExit("fresh result path required")
rows = []
created = False


def docker(*args, check=True):
    return subprocess.run(["docker", *args], capture_output=True, text=True,
                          check=check, timeout=120)


def cli(method, *args, wallet=True):
    command = ["exec", OWNER, "bitcoin-cli", *RPC]
    if wallet:
        command += ["-rpcwallet=proof"]
    command += [method, *[json.dumps(a) if not isinstance(a, str) else a for a in args]]
    output = docker(*command).stdout.strip()
    try:
        return json.loads(output)
    except json.JSONDecodeError:
        return output


def compact(n):
    if n < 253:
        return bytes([n])
    raise ValueError("fixture resource bound")


def vector(raw):
    return compact(len(raw)) + raw


def encode(inputs, outputs):
    raw = struct.pack("<i", 2) + b"\x00\x01" + compact(len(inputs))
    for item in inputs:
        raw += bytes.fromhex(item["txid"])[::-1] + struct.pack("<I", item["vout"])
        raw += vector(bytes.fromhex(item["scriptSig"]["hex"]))
        raw += struct.pack("<I", item["sequence"])
    raw += compact(len(outputs))
    for item in outputs:
        raw += struct.pack("<Q", round(item["value"] * 100_000_000))
        raw += vector(bytes.fromhex(item["scriptPubKey"]["hex"]))
    for item in inputs:
        raw += compact(len(item["txinwitness"]))
        for witness in item["txinwitness"]:
            raw += vector(bytes.fromhex(witness))
    return (raw + struct.pack("<I", 0)).hex()


def acceptance(name, inputs, outputs, expected):
    raw = encode(inputs, outputs)
    result = cli("testmempoolaccept", [raw], 0, wallet=False)[0]
    row = {"case": name, "allowed": result["allowed"], "expected": expected,
           "reason": result.get("reject-reason"), "txid": result["txid"]}
    rows.append(row)
    assert row["allowed"] == expected, row
    if not expected:
        assert "script" in (row["reason"] or "").lower(), row
    print(json.dumps(row), flush=True)


try:
    docker("run", "-d", "--name", OWNER, "--network", "none", "--cpus", "2",
           "--memory", "1g", "--pids-limit", "128", "--label", "zinc.commitment-proof=" + OWNER,
           IMAGE, "-regtest", "-server=1", "-listen=0", "-txindex=1",
           "-rpcuser=synthetic-proof", "-rpcpassword=synthetic-proof",
           "-fallbackfee=0.00001", "-minrelaytxfee=0", "-incrementalrelayfee=0")
    created = True
    for attempt in range(100):
        try:
            assert cli("getblockchaininfo", wallet=False)["chain"] == "regtest"
            break
        except (subprocess.CalledProcessError, json.JSONDecodeError):
            time.sleep(0.2)
    else:
        raise RuntimeError("isolated regtest node startup timed out")
    cli("createwallet", "proof", wallet=False)
    miner = cli("getnewaddress", "", "bech32")
    source = cli("getnewaddress", "", "bech32m")
    destination = cli("getnewaddress", "", "bech32m")
    other_destination = cli("getnewaddress", "", "bech32m")
    cli("generatetoaddress", 101, miner)
    outpoints = []
    for _ in range(2):
        txid = cli("sendtoaddress", source, 0.00000330)
        decoded = cli("getrawtransaction", txid, True, wallet=False)
        output = next(v for v in decoded["vout"] if v["scriptPubKey"].get("address") == source)
        assert round(output["value"] * 100_000_000) == 330
        outpoints.append({"txid": txid, "vout": output["n"], "sequence": 0xfffffffd})
        # Wallet coin selection must not consume the first fixture while funding
        # the second one. These locks belong only to this disposable wallet.
        assert cli("lockunspent", False, [{"txid": txid, "vout": output["n"]}])
    cli("generatetoaddress", 1, miner)
    for item in outpoints:
        assert cli("gettxout", item["txid"], item["vout"], wallet=False) is not None

    def signed(position, mode, recipient=destination):
        psbt = cli("createpsbt", [outpoints[position]], [{recipient: 0.00000330}], 0, True)
        signed_psbt = cli("walletprocesspsbt", psbt, True, mode, True)
        final = cli("finalizepsbt", signed_psbt["psbt"])
        assert final["complete"]
        result = cli("decoderawtransaction", final["hex"], wallet=False)
        signature = result["vin"][0]["txinwitness"][0]
        if mode == "ALL|ANYONECANPAY":
            assert len(signature) == 130 and signature.endswith("81")
        return result

    a, b = [signed(i, "ALL|ANYONECANPAY") for i in range(2)]
    acceptance("standalone A returns full value", a["vin"], a["vout"], True)
    acceptance("standalone B returns full value", b["vin"], b["vout"], True)
    acceptance("two returns share one payment", a["vin"] + b["vin"], a["vout"], True)
    acceptance("reordering keeps both signatures valid", b["vin"] + a["vin"], a["vout"], True)
    for mode in ["ALL", "DEFAULT"]:
        x, y = [signed(i, mode) for i in range(2)]
        acceptance(mode + " refuses merged inputs", x["vin"] + y["vin"], x["vout"], False)
    distinct = signed(1, "ALL|ANYONECANPAY", other_destination)
    acceptance("different returns cannot share one output", a["vin"] + distinct["vin"], a["vout"], False)
    acceptance("different returns cannot add outputs", a["vin"] + distinct["vin"], a["vout"] + distinct["vout"], False)
    changed = json.loads(json.dumps(a["vout"]))
    changed[0]["value"] = 0.00000331
    acceptance("payment amount remains committed", a["vin"] + b["vin"], changed, False)
    RESULT.write_text(json.dumps({"network": "isolated regtest", "oracle": IMAGE,
        "cases": rows, "sharedInputSats": 660, "ownedReturnSats": 330,
        "walletLossSats": 330, "realFunds": False}, indent=2) + "\n")
finally:
    if created:
        label = docker("inspect", OWNER, "--format", '{{index .Config.Labels "zinc.commitment-proof"}}').stdout.strip()
        if label != OWNER:
            raise RuntimeError("refusing cleanup outside owned proof namespace")
        docker("rm", "-f", OWNER)
