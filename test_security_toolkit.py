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


# ---------- Tests for the Vault Report (Module 10: pandas) ----------

def make_report_vault():
    """Build a small vault with known strengths for the report tests."""
    return [
        toolkit.SecureCredential("Email", "u1", "Abcd1234!xyz"),  # 12, Very Strong
        toolkit.SecureCredential("Bank", "u2", "password"),       # 8, Very Weak
        toolkit.SecureCredential("Store", "u3", "abcdefgh"),      # 8, Weak
        toolkit.SecureCredential("Game", "u4", "Abcd1234"),       # 8, Strong
        toolkit.SecureCredential("Forum", "u5", "abc"),           # 3, Very Weak
    ]


def test_build_vault_dataframe_columns_and_rows():
    """The DataFrame has one row per credential and the report columns."""
    dataframe = toolkit.build_vault_dataframe(make_report_vault())
    assert list(dataframe.columns) == toolkit.REPORT_COLUMNS
    assert len(dataframe) == len(make_report_vault())
    assert dataframe.loc[0, "length"] == len("Abcd1234!xyz")


def test_build_vault_dataframe_hides_passwords():
    """No full password appears anywhere in the DataFrame."""
    dataframe = toolkit.build_vault_dataframe(make_report_vault())
    assert "Abcd1234!xyz" not in dataframe.to_string()
    assert "password" not in dataframe["masked"].tolist()


def test_summarize_vault_average_length():
    """Average length is the mean of every password length."""
    vault = make_report_vault()
    dataframe = toolkit.build_vault_dataframe(vault)
    average_length, label_counts, weakest = toolkit.summarize_vault(dataframe)
    lengths = [len(credential.password) for credential in vault]
    assert average_length == pytest.approx(sum(lengths) / len(lengths))


def test_summarize_vault_label_counts():
    """Labels are counted and listed from weakest to strongest."""
    dataframe = toolkit.build_vault_dataframe(make_report_vault())
    average_length, label_counts, weakest = toolkit.summarize_vault(dataframe)
    assert label_counts == {"Very Weak": 2, "Weak": 1,
                            "Strong": 1, "Very Strong": 1}
    assert list(label_counts) == ["Very Weak", "Weak", "Strong", "Very Strong"]


def test_summarize_vault_weakest_entries():
    """The weakest entries are the lowest scores, shortest first on ties."""
    dataframe = toolkit.build_vault_dataframe(make_report_vault())
    average_length, label_counts, weakest = toolkit.summarize_vault(dataframe)
    assert len(weakest) == toolkit.WEAKEST_ENTRY_COUNT
    assert weakest["service"].tolist() == ["Bank", "Forum", "Store"]


def test_summarize_vault_empty():
    """An empty vault gives a zero average and no labels or entries."""
    dataframe = toolkit.build_vault_dataframe([])
    average_length, label_counts, weakest = toolkit.summarize_vault(dataframe)
    assert average_length == 0.0
    assert label_counts == {}
    assert weakest.empty


def test_do_vault_report_output(tmp_path, monkeypatch, capsys):
    """The menu action prints the report from the SQLite vault."""
    db_path = str(tmp_path / "vault.db")
    monkeypatch.setattr(toolkit, "VAULT_DB_FILE", db_path)
    toolkit.save_vault(db_path, make_report_vault())
    toolkit.do_vault_report()
    output = capsys.readouterr().out
    assert "Average password length: 7.8" in output
    assert "Very Weak: 2" in output
    assert "Abcd1234!xyz" not in output


# ---------- Tests for the Breach Check (Module 12: web, mocked) ----------

import requests

# SHA-1 of "password" is 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8.
PASSWORD_HASH = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
PASSWORD_PREFIX = PASSWORD_HASH[:toolkit.HASH_PREFIX_LENGTH]
PASSWORD_SUFFIX = PASSWORD_HASH[toolkit.HASH_PREFIX_LENGTH:]
LEAK_COUNT = 52256179


class FakeResponse:
    """A stand-in for requests.Response so tests never go online."""

    def __init__(self, text, status_code=200):
        self.text = text
        self.status_code = status_code

    def raise_for_status(self):
        """Raise HTTPError for 4xx/5xx codes like the real Response."""
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(
                str(self.status_code) + " Server Error")


def fake_range_body():
    """A range API body that lists the 'password' suffix."""
    return ("0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n" +
            PASSWORD_SUFFIX + ":" + str(LEAK_COUNT) + "\r\n" +
            "011053FD0102E94D6AE2F8B83D76FAF94F6:0\r\n")


def test_sha1_hash_known_value():
    """sha1_hash() gives the standard uppercase SHA-1 digest."""
    assert toolkit.sha1_hash("password") == PASSWORD_HASH


def test_count_in_range_response_found_and_missing():
    """The suffix count is read from the body; a missing suffix is 0."""
    body = fake_range_body()
    assert toolkit.count_in_range_response(body, PASSWORD_SUFFIX) == LEAK_COUNT
    assert toolkit.count_in_range_response(body, "F" * len(PASSWORD_SUFFIX)) == 0


def test_count_in_range_response_skips_bad_lines():
    """Malformed lines are ignored instead of crashing."""
    body = "garbage line\n" + PASSWORD_SUFFIX + ":notanumber\n"
    assert toolkit.count_in_range_response(body, PASSWORD_SUFFIX) == 0


def test_check_pwned_sends_only_prefix(monkeypatch):
    """Only the 5-character prefix is sent; the count is reported."""
    calls = []

    def fake_get(url, headers=None, timeout=None):
        calls.append((url, headers, timeout))
        return FakeResponse(fake_range_body())

    monkeypatch.setattr(toolkit.requests, "get", fake_get)
    count, error_message = toolkit.check_pwned_password("password")
    url, headers, timeout = calls[0]
    assert count == LEAK_COUNT
    assert error_message == ""
    assert url == toolkit.PWNED_API_URL + PASSWORD_PREFIX
    sent_part = url[len(toolkit.PWNED_API_URL):]
    assert len(sent_part) == toolkit.HASH_PREFIX_LENGTH
    assert PASSWORD_SUFFIX not in url
    assert "password" not in sent_part
    assert timeout == toolkit.REQUEST_TIMEOUT_SECONDS
    assert "User-Agent" in headers


def test_check_pwned_not_found(monkeypatch):
    """A password whose suffix is not listed has a count of 0."""
    monkeypatch.setattr(toolkit.requests, "get",
                        lambda url, headers=None, timeout=None:
                        FakeResponse("0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n"))
    count, error_message = toolkit.check_pwned_password("Zq9!unique-test-pw")
    assert count == 0
    assert error_message == ""


@pytest.mark.parametrize("exception, expected_text", [
    (requests.exceptions.ConnectionError("no network"), "internet connection"),
    (requests.exceptions.Timeout("slow"), "timed out"),
    (requests.exceptions.ConnectTimeout("slow connect"), "timed out"),
    (requests.exceptions.RequestException("odd"), "failed"),
])
def test_check_pwned_network_errors(monkeypatch, exception, expected_text):
    """No internet, timeouts, and other errors give clear messages."""
    def fake_get(url, headers=None, timeout=None):
        raise exception

    monkeypatch.setattr(toolkit.requests, "get", fake_get)
    count, error_message = toolkit.check_pwned_password("password")
    assert count is None
    assert expected_text in error_message


def test_check_pwned_http_error(monkeypatch):
    """A server error status is reported, not treated as 'not leaked'."""
    monkeypatch.setattr(toolkit.requests, "get",
                        lambda url, headers=None, timeout=None:
                        FakeResponse("", status_code=503))
    count, error_message = toolkit.check_pwned_password("password")
    assert count is None
    assert "503" in error_message


def test_do_breach_check_output(monkeypatch, capsys):
    """The menu action warns about a leaked password."""
    monkeypatch.setattr("builtins.input", lambda prompt: "password")
    monkeypatch.setattr(toolkit.requests, "get",
                        lambda url, headers=None, timeout=None:
                        FakeResponse(fake_range_body()))
    toolkit.do_breach_check()
    output = capsys.readouterr().out
    assert "WARNING" in output
    assert format(LEAK_COUNT, ",") in output


def test_do_breach_check_offline_message(monkeypatch, capsys):
    """The menu action explains the problem when offline."""
    def fake_get(url, headers=None, timeout=None):
        raise requests.exceptions.ConnectionError("no network")

    monkeypatch.setattr("builtins.input", lambda prompt: "password")
    monkeypatch.setattr(toolkit.requests, "get", fake_get)
    toolkit.do_breach_check()
    assert "Breach check unavailable" in capsys.readouterr().out


# ---------- Tests for the updated menu ----------

def test_menu_rejects_invalid_then_accepts(monkeypatch, capsys):
    """Bad menu entries are rejected; the new options are accepted."""
    answers = iter(["abc", "99", str(toolkit.MENU_BREACH)])
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    assert toolkit.get_menu_choice() == toolkit.MENU_BREACH
    output = capsys.readouterr().out
    assert "Please enter a number" in output
    assert "Invalid option" in output
    assert "Vault Report" in output
    assert "Breach Check" in output
