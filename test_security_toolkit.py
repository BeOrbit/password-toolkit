# Javon Mentore
# IS 241
# 10/25/26
#
# Test script for the Password Security Toolkit (Module 3: Python Testing).
# Run with:  python -m pytest -q test_security_toolkit.py

import pytest

import security_toolkit as toolkit


# ---------- Tests for rate_password() ----------

def test_rate_password_strong():
    """A long password with every character class scores the max."""
    score, label, feedback = toolkit.rate_password("Abcd1234!xyz")
    assert score == len(toolkit.STRENGTH_LABELS) - toolkit.POINTS_PER_RULE
    assert label == "Very Strong"
    assert feedback == []


def test_rate_password_weak_short():
    """A short, lowercase-only password scores low and gives tips."""
    score, label, feedback = toolkit.rate_password("abc")
    assert score < toolkit.MIN_PASSWORD_LENGTH
    assert len(feedback) > 0


def test_rate_password_common_is_zero():
    """A known common password is forced to a score of 0."""
    score, label, feedback = toolkit.rate_password("password")
    assert score == 0
    assert label == "Very Weak"


@pytest.mark.parametrize("password, expected_label", [
    ("Abcd1234!xyz", "Very Strong"),
    ("Abcd1234", "Strong"),
    ("abcdefgh", "Weak"),
    ("password", "Very Weak"),
])
def test_rate_password_labels(password, expected_label):
    """Several passwords map to their expected rating label."""
    score, label, feedback = toolkit.rate_password(password)
    assert label == expected_label


# ---------- Tests for generate_password() ----------

def test_generate_password_length():
    """The generated password matches the requested length."""
    requested = toolkit.DEFAULT_GENERATE_LENGTH
    result = toolkit.generate_password(requested)
    assert len(result) == requested


def test_generate_password_is_strong():
    """A generated password at default length rates Very Strong."""
    result = toolkit.generate_password(toolkit.DEFAULT_GENERATE_LENGTH)
    score, label, feedback = toolkit.rate_password(result)
    assert label == "Very Strong"


# ---------- Tests for the Credential classes (OOP) ----------

def test_credential_str():
    """The base Credential shows all three fields in its string."""
    credential = toolkit.Credential("GitHub", "javon", "secret12")
    text = str(credential)
    assert "GitHub" in text
    assert "javon" in text
    assert "secret12" in text


def test_secure_credential_masks_password():
    """SecureCredential hides most of the password in its string."""
    credential = toolkit.SecureCredential("GitHub", "javon", "secret12")
    text = str(credential)
    assert "secret12" not in text
    assert "*" in text


def test_secure_credential_inherits_to_record():
    """The subclass still uses the parent's to_record() method."""
    credential = toolkit.SecureCredential("GitHub", "javon", "secret12")
    record = credential.to_record()
    assert record == "GitHub" + toolkit.FIELD_SEPARATOR + \
        "javon" + toolkit.FIELD_SEPARATOR + "secret12"


# ---------- Tests for analyze_breach_log() (Regex + files) ----------

def test_analyze_breach_log_counts(tmp_path):
    """Emails are found and unique ones are counted correctly."""
    sample = "a@test.com failed\nb@test.com ok\na@test.com again\n"
    log = tmp_path / "sample_log.txt"
    log.write_text(sample)
    total, unique_count, domain_counts = toolkit.analyze_breach_log(str(log))
    assert total == len(("a", "b", "a"))
    assert unique_count == len(("a", "b"))
    assert domain_counts["test.com"] == total


def test_analyze_breach_log_missing_file():
    """A missing file returns zeros instead of crashing."""
    total, unique_count, domain_counts = \
        toolkit.analyze_breach_log("no_such_file_12345.txt")
    assert total == 0
    assert unique_count == 0
    assert domain_counts == {}


# ---------- Tests for the vault save/load round trip ----------

def test_save_and_load_vault(tmp_path):
    """A saved credential can be loaded back from the vault file."""
    vault_path = str(tmp_path / "vault_test.txt")
    credential = toolkit.SecureCredential("Email", "user1", "Abcd1234!")
    saved = toolkit.save_credential(vault_path, credential)
    assert saved is True
    vault = toolkit.load_vault(vault_path)
    assert len(vault) == toolkit.POINTS_PER_RULE
    assert vault[0].service == "Email"
    assert vault[0].username == "user1"


# ---------- Tests for reused-password detection ----------

def test_find_reused_password_found():
    """A password shared by two services is reported for both."""
    vault = [
        toolkit.SecureCredential("Email", "user1", "Abcd1234!"),
        toolkit.SecureCredential("Bank", "user2", "Abcd1234!"),
        toolkit.SecureCredential("Store", "user3", "Other999#"),
    ]
    matches = toolkit.find_reused_password(vault, "Abcd1234!")
    assert "Email" in matches
    assert "Bank" in matches
    assert "Store" not in matches


def test_find_reused_password_none():
    """A brand-new password matches nothing in the vault."""
    vault = [toolkit.SecureCredential("Email", "user1", "Abcd1234!")]
    matches = toolkit.find_reused_password(vault, "Unused123!")
    assert matches == []


# ---------- Tests for vault search ----------

def test_search_vault_case_insensitive():
    """Search matches part of the service name, ignoring case."""
    vault = [
        toolkit.SecureCredential("GitHub", "user1", "Abcd1234!"),
        toolkit.SecureCredential("GitLab", "user2", "Abcd1234!"),
        toolkit.SecureCredential("Bank", "user3", "Abcd1234!"),
    ]
    results = toolkit.search_vault(vault, "git")
    assert len(results) == len(("GitHub", "GitLab"))


# ---------- Tests for delete and overwrite ----------

def test_delete_credential(tmp_path):
    """Deleting a service removes it and keeps the others."""
    vault_path = str(tmp_path / "vault_del.txt")
    toolkit.save_credential(
        vault_path, toolkit.SecureCredential("Email", "u1", "Abcd1234!"))
    toolkit.save_credential(
        vault_path, toolkit.SecureCredential("Bank", "u2", "Abcd1234!"))
    removed = toolkit.delete_credential(vault_path, "email")
    assert removed == toolkit.POINTS_PER_RULE
    remaining = toolkit.load_vault(vault_path)
    assert len(remaining) == toolkit.POINTS_PER_RULE
    assert remaining[0].service == "Bank"
