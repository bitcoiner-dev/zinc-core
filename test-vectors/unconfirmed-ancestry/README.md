# Unconfirmed ancestry proof model

Run `python3 -I test-vectors/unconfirmed-ancestry/test_reference_model.py`.
The 22 abstract scenarios are regression evidence, not consensus verification.
Every independently chosen witness alternative, expected outcome and claimed
witness-independent field affects the result and process exit status. Mutation
controls deliberately corrupt secondary alternatives to prove the gate fails.
The variant budget refuses excessive combinations rather than sampling them.

Core CPFP runtime tests live in `src/cpfp/tests.rs`. Real Bitcoin/Ord witness
alternative experiments run in the private qualification harness. Neither the
model nor CPFP hardening enables unconfirmed-parent purchase signing.
