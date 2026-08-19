# solsentry

A fast, dependency-free heuristic pattern scanner for Solidity smart contracts.

`solsentry` is **not** a replacement for Slither, Foundry fuzzing, Medusa, or Halmos — it's a first-pass triage tool. It scans `.sol` files line-by-line for known-risky patterns (unsafe randomness, `tx.origin` auth, unguarded external calls, pre-0.8.0 unchecked arithmetic, unbounded loops, etc.) and flags them with severity, line number, and a short explanation — in milliseconds, with zero setup.

Run it first, get a map of what to look at closely, then bring in the heavier tools for the parts that matter.

## Install

```bash
git clone https://github.com/<your-username>/solsentry
cd solsentry
pip install -e .
```

No external dependencies — pure Python 3.8+ standard library.

## Usage

```bash
solsentry path/to/contract.sol
solsentry path/to/contracts_dir/          # recursively scans all .sol files
solsentry . --min-severity HIGH           # only show HIGH severity findings
solsentry . --no-color                    # plain output, useful for CI logs
```

Exit code is `1` if any HIGH severity finding is present, `0` otherwise — so it's usable as a CI gate.

### Example

```bash
solsentry examples/VulnerableVault.sol
```

```
examples/VulnerableVault.sol
----------------------------
  [HIGH  ] SOL001  line 11
    owner = tx.origin;
    -> Use of tx.origin for authorization is unsafe — an attacker can proxy
       a call through a malicious contract. Use msg.sender instead.

  [HIGH  ] SOL002  line 20
    (bool success, ) = msg.sender.call{value: amount}("");
    -> Low-level .call{value: ...} sends ETH via an external call. Verify
       Checks-Effects-Interactions ordering...
...
========================================
Scanned 1 file(s) — 10 finding(s), 7 HIGH severity
```

## Current rule set

| ID | Severity | Detects |
|---|---|---|
| SOL001 | HIGH | `tx.origin` used for authorization |
| SOL002 | HIGH | `.call{value: ...}` — verify CEI ordering / reentrancy guard |
| SOL003 | MEDIUM | `selfdestruct()` present |
| SOL004 | MEDIUM | `block.timestamp` usage |
| SOL005 | HIGH | `blockhash` / `block.difficulty` / `block.prevrandao` as randomness source |
| SOL006 | LOW | Solidity `<0.8.0` — unchecked arithmetic by default |
| SOL007 | MEDIUM | `delegatecall()` present |
| SOL008 | LOW | `.transfer()` / `.send()` — fixed gas stipend risk |
| SOL009 | MEDIUM | Loop bound by `.length` — possible unbounded-loop DoS |
| SOL010 | LOW | `external`/`public` function with no visible access modifier (informational, high false-positive rate by design) |
| SOL011 | LOW | `TODO` / `FIXME` / `XXX` comments |

## Philosophy

Every finding is a **starting point for manual review**, not a verdict. This is a regex/line-heuristic tool — it has no understanding of control flow, so it will:
- Miss logic bugs that don't match a known textual pattern
- Produce false positives (especially SOL010)
- Not understand multi-line context perfectly

That tradeoff is intentional: it optimizes for speed and zero setup over precision. Use it as the first five seconds of an audit, not the last five.

## Roadmap ideas

- [ ] AST-based analysis (via `py-solc-ast` or similar) to reduce false positives
- [ ] Config file to enable/disable specific rules per project
- [ ] JSON output mode for CI integration
- [ ] Rust/Substrate rule set as a companion mode

## Contributing

Issues and PRs welcome — especially new rule proposals with a clear rationale and a test case.

## License

MIT
