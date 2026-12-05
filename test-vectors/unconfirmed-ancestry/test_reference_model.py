import copy, importlib.util, itertools, json, pathlib, subprocess, sys, tempfile, unittest
ROOT = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location("model", ROOT / "reference_model.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)
CATALOG = json.loads((ROOT / "catalog.json").read_text())

class ProofTests(unittest.TestCase):
    def test_all_original_cases_and_variants_pass(self):
        for case in CATALOG["cases"]:
            with self.subTest(case=case["id"]):
                result = model.check_case(case)
                self.assertTrue(result["pass"], result)
    def test_secondary_witness_delivery_mutation_fails(self):
        case = copy.deepcopy(next(c for c in CATALOG["cases"] if c["id"] == "V03"))
        def mutated(c, variant):
            result = model.evaluate(c, variant)
            if variant.get("a1") == "w1": result["named_destination"]["offset"] += 1
            return result
        result = model.check_case(case, mutated)
        self.assertFalse(result["pass"])
        self.assertFalse(result["witness_independent_claim"])
    def test_secondary_witness_coasset_mutation_fails(self):
        case = next(c for c in CATALOG["cases"] if c["id"] == "V03")
        def mutated(c, variant):
            result = model.evaluate(c, variant)
            if variant.get("a1") == "w1": result["wallet_outputs_possible_unindexed"] = []
            return result
        result = model.check_case(case, mutated)
        self.assertFalse(result["pass"])
        self.assertTrue(result["witness_independent_claim"])
    def test_independent_ancestor_witness_combinations_are_not_skipped(self):
        case = copy.deepcopy(CATALOG["cases"][1])
        for tx in case["unconfirmed"]: tx["witness_variants"] = {"w0": {}, "w1": {}}
        seen = []
        def observe(c, v):
            seen.append(tuple(v.values()))
            return model.evaluate(c, v)
        self.assertTrue(model.check_case(case, observe)["pass"])
        self.assertEqual(set(seen), set(itertools.product(("w0", "w1"), repeat=2)))
    def test_wrong_expected_and_exit_status_fail(self):
        catalog = copy.deepcopy(CATALOG)
        catalog["cases"][0]["expected"]["named_destination"]["offset"] += 1
        with tempfile.TemporaryDirectory() as directory:
            file = pathlib.Path(directory) / "wrong.json"
            file.write_text(json.dumps(catalog))
            result = subprocess.run([sys.executable, "-B", "-I", str(ROOT/"reference_model.py"), str(file)], capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stdout)["passed"], len(catalog["cases"])-1)
    def test_variant_budget_cannot_silently_truncate(self):
        case = copy.deepcopy(CATALOG["cases"][1])
        for tx in case["unconfirmed"]: tx["witness_variants"] = {f"w{i}": {} for i in range(17)}
        self.assertFalse(model.check_case(case)["pass"])

if __name__ == "__main__": unittest.main()
