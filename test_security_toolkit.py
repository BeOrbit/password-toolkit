# Javon Mentore
# IS 241
# 11/28/26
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


# ---------- Tests for VaultDB (Module 11: Databases/SQL) ----------

def test_vaultdb_insert_and_select(tmp_path):
    """Inserted credentials come back from SELECT in saved order."""
    database = toolkit.VaultDB(str(tmp_path / "vault.db"))
    database.add_credential(toolkit.Credential("Email", "u1", "Abcd1234!"))
    database.add_credential(toolkit.Credential("Bank", "u2", "Other999#"))
    stored = database.get_all_credentials()
    assert database.count() == len(("Email", "Bank"))
    assert stored[0].service == "Email"
    assert stored[1].password == "Other999#"
    assert isinstance(stored[0], toolkit.SecureCredential)
    database.close()


def test_vaultdb_placeholders_store_text_literally(tmp_path):
    """? placeholders store quote-filled text safely (no SQL injection)."""
    database = toolkit.VaultDB(str(tmp_path / "vault.db"))
    tricky = "x'); DROP TABLE credentials; --"
    database.add_credential(toolkit.Credential(tricky, "u1", "Abcd1234!"))
    stored = database.get_all_credentials()
    assert stored[0].service == tricky
    assert database.count() == toolkit.POINTS_PER_RULE
    database.close()


def test_vaultdb_delete_service(tmp_path):
    """DELETE removes only the matching service, ignoring case."""
    database = toolkit.VaultDB(str(tmp_path / "vault.db"))
    database.add_credential(toolkit.Credential("GitHub", "u1", "Abcd1234!"))
    database.add_credential(toolkit.Credential("Bank", "u2", "Abcd1234!"))
    removed = database.delete_service("github")
    assert removed == toolkit.POINTS_PER_RULE
    assert database.get_all_credentials()[0].service == "Bank"
    database.close()


def test_vaultdb_data_persists_between_connections(tmp_path):
    """Data written by one VaultDB is read by a new one on the same file."""
    path = str(tmp_path / "vault.db")
    first = toolkit.VaultDB(path)
    first.add_credential(toolkit.Credential("Email", "u1", "Abcd1234!"))
    del first
    second = toolkit.VaultDB(path)
    assert second.count() == toolkit.POINTS_PER_RULE
    second.close()


def test_vaultdb_close_and_del(tmp_path):
    """close() and __del__ release the connection; later use fails cleanly."""
    database = toolkit.VaultDB(str(tmp_path / "vault.db"))
    database.__del__()
    assert database.connection is None
    with pytest.raises(toolkit.VaultDBError):
        database.count()


def test_vaultdb_bad_file_raises(tmp_path):
    """A file that is not a SQLite database raises VaultDBError."""
    bad = tmp_path / "not_a_db.db"
    bad.write_text("this is not a database " * 100)
    with pytest.raises(toolkit.VaultDBError):
        toolkit.VaultDB(str(bad))


def test_load_vault_bad_file_prints_message(tmp_path, capsys):
    """load_vault() on a damaged database prints an error, returns []."""
    bad = tmp_path / "not_a_db.db"
    bad.write_text("this is not a database " * 100)
    vault = toolkit.load_vault(str(bad))
    assert vault == []
    assert "Could not open the vault database" in capsys.readouterr().out


def test_save_credential_bad_file_returns_false(tmp_path):
    """save_credential() reports failure on a damaged database."""
    bad = tmp_path / "not_a_db.db"
    bad.write_text("this is not a database " * 100)
    credential = toolkit.Credential("Email", "u1", "Abcd1234!")
    assert toolkit.save_credential(str(bad), credential) is False


def test_migrate_text_vault(tmp_path):
    """An old vault.txt is moved into SQLite and kept as a backup."""
    text_path = tmp_path / "vault.txt"
    db_path = str(tmp_path / "vault.db")
    text_path.write_text("Email|u1|Abcd1234!\nBank|u2|Other999#\n")
    moved = toolkit.migrate_text_vault(str(text_path), db_path)
    assert moved == len(("Email", "Bank"))
    assert len(toolkit.load_vault(db_path)) == moved
    assert not text_path.exists()
    assert (tmp_path / ("vault.txt" + toolkit.MIGRATED_SUFFIX)).exists()


def test_migrate_skips_when_database_has_data(tmp_path):
    """Migration does nothing if the database already has credentials."""
    text_path = tmp_path / "vault.txt"
    db_path = str(tmp_path / "vault.db")
    text_path.write_text("Email|u1|Abcd1234!\n")
    toolkit.save_credential(db_path, toolkit.Credential("Bank", "u2", "X1!abcde"))
    moved = toolkit.migrate_text_vault(str(text_path), db_path)
    assert moved == 0
    assert text_path.exists()
