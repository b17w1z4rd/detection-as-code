import pytest

from dac.sigma import SigmaRule, _tokenize


def _rule(detection):
    return SigmaRule(title="t", id="x", level="low", logsource={}, detection=detection)


def test_endswith_and_contains_and():
    r = _rule({
        "img": {"Image|endswith": "\\powershell.exe"},
        "flag": {"CommandLine|contains": " -enc "},
        "condition": "img and flag",
    })
    assert r.matches({"Image": "C:\\x\\powershell.exe", "CommandLine": "x -enc y"})
    assert not r.matches({"Image": "C:\\x\\powershell.exe", "CommandLine": "x -File y"})


def test_list_value_is_or():
    r = _rule({
        "sel": {"CommandLine|contains": [" -enc ", " -e "]},
        "condition": "sel",
    })
    assert r.matches({"CommandLine": "a -e b"})
    assert not r.matches({"CommandLine": "a -File b"})


def test_and_not_filter():
    r = _rule({
        "sel": {"TargetImage|endswith": "\\lsass.exe"},
        "filter": {"SourceImage|endswith": "\\MsMpEng.exe"},
        "condition": "sel and not filter",
    })
    assert r.matches({"TargetImage": "x\\lsass.exe", "SourceImage": "x\\rundll32.exe"})
    assert not r.matches({"TargetImage": "x\\lsass.exe", "SourceImage": "x\\MsMpEng.exe"})


def test_one_of_glob():
    r = _rule({
        "sel_a": {"A": "1"},
        "sel_b": {"B": "2"},
        "condition": "1 of sel_*",
    })
    assert r.matches({"A": "1"})
    assert r.matches({"B": "2"})
    assert not r.matches({"C": "3"})


def test_all_of_them():
    r = _rule({
        "a": {"A": "1"},
        "b": {"B": "2"},
        "condition": "all of them",
    })
    assert r.matches({"A": "1", "B": "2"})
    assert not r.matches({"A": "1"})


def test_case_insensitive_by_default():
    r = _rule({"sel": {"Image|endswith": "\\POWERSHELL.EXE"}, "condition": "sel"})
    assert r.matches({"Image": "c:\\x\\powershell.exe"})


def test_cased_modifier():
    r = _rule({"sel": {"User|cased": "ADMIN"}, "condition": "sel"})
    assert not r.matches({"User": "admin"})
    assert r.matches({"User": "ADMIN"})


def test_parentheses_precedence():
    r = _rule({
        "a": {"A": "1"}, "b": {"B": "2"}, "c": {"C": "3"},
        "condition": "a and (b or c)",
    })
    assert r.matches({"A": "1", "C": "3"})
    assert not r.matches({"A": "1"})


def test_re_modifier():
    r = _rule({"sel": {"CommandLine|re": r"-enc\s+[A-Za-z0-9+/=]{8,}"}, "condition": "sel"})
    assert r.matches({"CommandLine": "powershell -enc SQBFAFgABBBB"})
    assert not r.matches({"CommandLine": "powershell -enc short"})


def test_missing_field_is_no_match():
    r = _rule({"sel": {"Image|endswith": "\\x.exe"}, "condition": "sel"})
    assert not r.matches({})


def test_unknown_selection_raises():
    r = _rule({"sel": {"A": "1"}, "condition": "sel and ghost"})
    with pytest.raises(ValueError):
        r.matches({"A": "1"})


def test_tokenizer_basic():
    assert _tokenize("a and (b or not c)") == ["a", "and", "(", "b", "or", "not", "c", ")"]
