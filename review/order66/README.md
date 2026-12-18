# ORDER 66: NVIDIA → HERETIC FALLBACK REVIEW

## Project and Review Objective
Review and verify the isolated prototype implementation of the NVIDIA → HERETIC LOCAL → EXPLICIT FAILURE routing architecture.

## Base Commit
bfc3c81caa2837c53baa6930c3c9a458b1c0acc0

## Branch Name
nvidia-heretic-fallback

## Branch HEAD
bfc3c81caa2837c53baa6930c3c9a458b1c0acc0

## Required Routing Contract
Explicit NVIDIA → NVIDIA NIM → isolated Heretic at http://127.0.0.1:11436/v1 → explicit failure.

## Known Limitations
- Downstream inference compatibility requires running Heretic instance (not available in review environment)
- Audit logging fields (fallback reason, retry count) not fully implemented in prototype
- Some test failures are pre-existing and unrelated to this prototype

## Review Instructions
1. Examine the complete diff in complete-diff.patch
2. Review the modified files for correctness
3. Verify the test matrix T1-T12
4. Check preservation of original working tree
5. Verify no live provider requests or API quota consumption
6. Focus on the routing contract: NVIDIA → Heretic → Explicit Failure

## Review Checklist
- [ ] Routing contract implementation correctness
- [ ] NVIDIA failure fallback path verification
- [ ] OpenRouter hijacking prevention
- [ ] Provider isolation (provider=auto, provider=openrouter preserved)
- [ ] Preservation of existing work (stash, candidate tests, turn_context.py)
- [ ] No live provider requests or quota consumption
- [ ] Code quality and syntax validation
