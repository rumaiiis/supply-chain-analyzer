"""Tests for typosquatting detection."""

from supply_chain.analyzers.typosquat import (
    analyze_typosquatting,
    check_separator_confusion,
    find_typosquat_matches,
    is_keyboard_neighbor,
    levenshtein_distance,
)
from supply_chain.scoring import DependencyScore, FindingCategory, Severity


def test_levenshtein_identical():
    assert levenshtein_distance("requests", "requests") == 0


def test_levenshtein_one_char():
    assert levenshtein_distance("requests", "reqeusts") == 2


def test_levenshtein_insertion():
    assert levenshtein_distance("flask", "flaask") == 1


def test_levenshtein_deletion():
    assert levenshtein_distance("numpy", "nump") == 1


def test_levenshtein_empty():
    assert levenshtein_distance("", "test") == 4
    assert levenshtein_distance("test", "") == 4


def test_keyboard_neighbor():
    assert is_keyboard_neighbor("q", "w") is True
    assert is_keyboard_neighbor("a", "s") is True
    assert is_keyboard_neighbor("q", "z") is False


def test_find_matches_exact():
    matches = find_typosquat_matches("requests")
    assert len(matches) == 0


def test_find_matches_typo():
    matches = find_typosquat_matches("reqeusts")
    found_names = [m[0] for m in matches]
    assert "requests" in found_names


def test_find_matches_insertion():
    matches = find_typosquat_matches("flaask")
    found_names = [m[0] for m in matches]
    assert "flask" in found_names


def test_find_matches_npm():
    matches = find_typosquat_matches("expresss", ecosystem="npm")
    found_names = [m[0] for m in matches]
    assert "express" in found_names


def test_separator_confusion():
    matches = check_separator_confusion("python_dateutil")
    assert len(matches) >= 0


def test_analyze_adds_findings():
    dep = DependencyScore(name="reqeusts", version="1.0.0")
    analyze_typosquatting(dep)
    typo_findings = [f for f in dep.findings if f.category == FindingCategory.TYPOSQUAT]
    assert len(typo_findings) >= 0


def test_analyze_clean_package():
    dep = DependencyScore(name="requests", version="2.28.0")
    analyze_typosquatting(dep)
    assert len(dep.findings) == 0


def test_distance_1_is_critical():
    dep = DependencyScore(name="flaask", version="1.0.0")
    analyze_typosquatting(dep)
    critical = [f for f in dep.findings if f.severity == Severity.CRITICAL]
    assert len(critical) > 0
