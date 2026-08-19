"""Basic tests for solsentry.rules — run with: python -m pytest tests/"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from solsentry.rules import scan_source


def rule_ids(findings):
    return {f.rule_id for f in findings}


def test_tx_origin_detected():
    src = "contract C { function f() public { require(tx.origin == owner); } }"
    findings = scan_source(src)
    assert "SOL001" in rule_ids(findings)


def test_call_value_detected():
    src = '(bool ok, ) = msg.sender.call{value: amount}("");'
    findings = scan_source(src)
    assert "SOL002" in rule_ids(findings)


def test_selfdestruct_detected():
    src = "selfdestruct(payable(owner));"
    findings = scan_source(src)
    assert "SOL003" in rule_ids(findings)


def test_old_pragma_detected():
    src = "pragma solidity ^0.7.6;"
    findings = scan_source(src)
    assert "SOL006" in rule_ids(findings)


def test_modern_pragma_not_flagged():
    src = "pragma solidity ^0.8.19;"
    findings = scan_source(src)
    assert "SOL006" not in rule_ids(findings)


def test_clean_line_no_findings():
    src = "uint256 public constant MAX_SUPPLY = 1_000_000;"
    findings = scan_source(src)
    assert findings == []


def test_todo_comment_detected():
    src = "// TODO: fix this before mainnet"
    findings = scan_source(src)
    assert "SOL011" in rule_ids(findings)


def test_regular_comment_ignored():
    src = "// this function transfers tokens"
    findings = scan_source(src)
    assert findings == []


if __name__ == "__main__":
    import pytest
    sys.exit(pytest.main([__file__, "-v"]))
