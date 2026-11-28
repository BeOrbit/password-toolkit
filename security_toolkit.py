# Javon Mentore
# IS 241
# 11/28/26
#
# FINAL PROJECT: Password Security Toolkit
#
# A menu-driven program that helps a user check password strength,
# generate strong passwords, store credentials in a SQLite vault,
# search and delete vault entries, warn about reused passwords, and
# scan a breach log file for leaked emails.
#
# Module coverage (every module used):
#   Module 1 & 2  - Review Python Fundamentals: variables, input/output,
#                   conditionals, flag-controlled loops, functions,
#                   formatted output, named constants.
#   Module 3      - Python Testing: see test_security_toolkit.py (pytest).
#   Module 4      - Basics of OOP: the Credential class.
#   Module 5 & 6  - Container Data Types: list (the vault), dict
#                   (strength labels and domain counts), set (common weak
#                   passwords and unique emails), tuple (returned results).
#   Module 7      - Advanced OOP: SecureCredential inherits from Credential,
#                   calls super(), and overrides __str__.
#   Module 8      - Regular Expressions: the re module checks password
#                   character classes and extracts emails from the log.
#   Module 9      - Git/GitHub: the project is a git repository with one
#                   commit per feature, pushed to GitHub (account BeOrbit).
#   Module 10     - Data Analysis: the Vault Report loads the vault into a
#                   pandas DataFrame and shows the average password length,
#                   the count per strength label, and the weakest entries.
#   Module 11    - Databases/SQL: the VaultDB class stores the vault in
#                   SQLite (CREATE TABLE, INSERT with ? placeholders,
#                   SELECT and DELETE queries, connection closed in __del__).
#   Module 12     - Data on the Web: the Breach Check uses requests to query
#                   the Have I Been Pwned Pwned Passwords range API, sending
#                   only the first 5 characters of the password's SHA-1 hash.

import hashlib
import os
import random
import re
import sqlite3
import string

import pandas as pd
import requests

# ----- Menu option constants -----
MENU_CHECK = 1
MENU_GENERATE = 2
MENU_SAVE = 3
MENU_VIEW = 4
MENU_SEARCH = 5
MENU_DELETE = 6
MENU_ANALYZE = 7
MENU_REPORT = 8
MENU_BREACH = 9
MENU_EXIT = 10
VALID_MENU_OPTIONS = (MENU_CHECK, MENU_GENERATE, MENU_SAVE, MENU_VIEW,
                      MENU_SEARCH, MENU_DELETE, MENU_ANALYZE, MENU_REPORT,
                      MENU_BREACH, MENU_EXIT)

# ----- Password rule constants -----
MIN_PASSWORD_LENGTH = 8
MIN_GENERATE_LENGTH = 8
MAX_GENERATE_LENGTH = 64
DEFAULT_GENERATE_LENGTH = 16
MASK_VISIBLE_CHARS = 2
POINTS_PER_RULE = 1

# ----- Character set constants (used for generation) -----
LOWERCASE = string.ascii_lowercase
UPPERCASE = string.ascii_uppercase
DIGITS = string.digits
SPECIAL = "!@#$%^&*()-_=+?"
ALL_CHARACTERS = LOWERCASE + UPPERCASE + DIGITS + SPECIAL

# ----- Regular expression constants (Module 8) -----
HAS_LOWER = r"[a-z]"
HAS_UPPER = r"[A-Z]"
HAS_DIGIT = r"\d"
HAS_SPECIAL = r"[^A-Za-z0-9]"
EMAIL_PATTERN = r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"

# ----- File and formatting constants -----
VAULT_DB_FILE = "vault.db"
LEGACY_VAULT_FILE = "vault.txt"
MIGRATED_SUFFIX = ".migrated"
FIELD_SEPARATOR = "|"
FIELD_COUNT = 3
EMAIL_DOMAIN_INDEX = 1
LINE_WIDTH = 60

# ----- SQL constants (Module 11) -----
SQL_CREATE_TABLE = """
    CREATE TABLE IF NOT EXISTS credentials (
        id       INTEGER PRIMARY KEY AUTOINCREMENT,
        service  TEXT NOT NULL,
        username TEXT NOT NULL,
        password TEXT NOT NULL
    )
"""
SQL_INSERT = ("INSERT INTO credentials (service, username, password) "
              "VALUES (?, ?, ?)")
SQL_SELECT_ALL = "SELECT service, username, password FROM credentials ORDER BY id"
SQL_COUNT = "SELECT COUNT(*) FROM credentials"
SQL_DELETE_SERVICE = "DELETE FROM credentials WHERE LOWER(service) = LOWER(?)"
SQL_DELETE_ALL = "DELETE FROM credentials"
FIRST_COLUMN = 0

# ----- Vault Report constants (Module 10) -----
WEAKEST_ENTRY_COUNT = 3
AVERAGE_DECIMAL_PLACES = 1
REPORT_COLUMNS = ["service", "username", "masked", "length", "score", "label"]
WEAKEST_SORT_COLUMNS = ["score", "length"]
WEAKEST_DISPLAY_COLUMNS = ["service", "username", "masked", "label"]

# ----- Breach Check constants (Module 12) -----
PWNED_API_URL = "https://api.pwnedpasswords.com/range/"
HASH_PREFIX_LENGTH = 5
REQUEST_TIMEOUT_SECONDS = 10
API_HEADERS = {
    "User-Agent": "IS241-Password-Security-Toolkit",
    "Add-Padding": "true",
}
RESPONSE_SEPARATOR = ":"
RESPONSE_FIELD_COUNT = 2
RESPONSE_SUFFIX_INDEX = 0
RESPONSE_COUNT_INDEX = 1

# ----- A set of common weak passwords (Module 5/6: set) -----
COMMON_WEAK_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "abc123",
    "password1", "111111", "letmein", "iloveyou", "admin"
}

# ----- A dict mapping a strength score to a label (Module 5/6: dict) -----
STRENGTH_LABELS = {
    0: "Very Weak",
    1: "Very Weak",
    2: "Weak",
    3: "Fair",
    4: "Strong",
    5: "Very Strong"
}


class Credential:
    """A basic stored credential (Module 4: Basics of OOP).

    Attributes:
        service (str): the website or app the login is for.
        username (str): the account username or email.
        password (str): the account password.
    """

    def __init__(self, service, username, password):
        self.service = service
        self.username = username
        self.password = password

    def to_record(self):
        """Return the credential as one text line for the vault file.

        Returns:
            str: fields joined by the field separator.
        """
        return (self.service + FIELD_SEPARATOR +
                self.username + FIELD_SEPARATOR + self.password)

    def __str__(self):
        """Return a readable line showing the full credential."""
        return (self.service + " | " + self.username +
                " | " + self.password)


class SecureCredential(Credential):
    """A credential that also rates and masks its password.

    This subclass demonstrates Advanced OOP (Module 7): it inherits
    from Credential, calls super() in its constructor, and overrides
    __str__ so it hides the password and shows a strength label.
    """

    def __init__(self, service, username, password):
        super().__init__(service, username, password)
        score, label, feedback = rate_password(password)
        self.strength_score = score
        self.strength_label = label

    def masked_password(self):
        """Return the password with most characters hidden.

        Returns:
            str: first characters shown, the rest replaced by '*'.
        """
        visible = self.password[:MASK_VISIBLE_CHARS]
        hidden_count = len(self.password) - MASK_VISIBLE_CHARS
        if hidden_count < 0:
            hidden_count = 0
        return visible + ("*" * hidden_count)

    def __str__(self):
        """Return a readable line with the password masked."""
        return (self.service + " | " + self.username + " | " +
                self.masked_password() + " | " + self.strength_label)


class VaultDBError(Exception):
    """Raised when the vault database cannot be opened or used."""


class VaultDB:
    """Stores credentials in a SQLite database (Module 11: Databases/SQL).

    Attributes:
        filename (str): the path to the SQLite database file.
        connection (sqlite3.Connection): the open connection, or None
            once the database has been closed.
    """

    def __init__(self, filename):
        """Open (or create) the database and make sure the table exists.

        Args:
            filename (str): the path to the SQLite database file.

        Side effects:
            Creates the database file and the credentials table if
            they do not exist yet.

        Raises:
            VaultDBError: if the file cannot be opened or is not a
                valid SQLite database.
        """
        self.filename = filename
        self.connection = None
        try:
            self.connection = sqlite3.connect(filename)
            self.connection.execute(SQL_CREATE_TABLE)
            self.connection.commit()
        except sqlite3.Error as error:
            self.close()
            raise VaultDBError("Could not open the vault database '" +
                               filename + "' (" + str(error) + "). "
                               "The file may be damaged or not a database.")

    def _run(self, sql, parameters=()):
        """Run one SQL statement and commit it.

        Args:
            sql (str): the SQL statement (with ? placeholders).
            parameters (tuple): the values for the placeholders.

        Returns:
            sqlite3.Cursor: the cursor, so callers can fetch rows.

        Side effects:
            Commits the change to the database file.

        Raises:
            VaultDBError: if the database is closed or the query fails.
        """
        if self.connection is None:
            raise VaultDBError("The vault database is already closed.")
        try:
            cursor = self.connection.execute(sql, parameters)
            self.connection.commit()
        except sqlite3.Error as error:
            raise VaultDBError("Vault database error: " + str(error))
        return cursor

    def add_credential(self, credential):
        """Insert one credential using ? placeholders.

        Args:
            credential (Credential): the credential to store.

        Returns:
            int: the id of the new row.

        Side effects:
            Adds a row to the credentials table.
        """
        cursor = self._run(SQL_INSERT, (credential.service,
                                        credential.username,
                                        credential.password))
        return cursor.lastrowid

    def get_all_credentials(self):
        """Select every stored credential in the order it was saved.

        Returns:
            list: a list of SecureCredential objects.
        """
        cursor = self._run(SQL_SELECT_ALL)
        credentials = []
        for service, username, password in cursor.fetchall():
            credentials.append(SecureCredential(service, username, password))
        return credentials

    def count(self):
        """Return how many credentials are stored.

        Returns:
            int: the number of rows in the credentials table.
        """
        cursor = self._run(SQL_COUNT)
        return cursor.fetchone()[FIRST_COLUMN]

    def delete_service(self, service):
        """Delete every credential for a service (case-insensitive).

        Args:
            service (str): the service name to remove.

        Returns:
            int: how many rows were deleted.

        Side effects:
            Removes rows from the credentials table.
        """
        cursor = self._run(SQL_DELETE_SERVICE, (service,))
        return cursor.rowcount

    def replace_all(self, credentials):
        """Replace the whole vault with a new list of credentials.

        The delete and the inserts run in one transaction, so a failure
        leaves the old vault unchanged.

        Args:
            credentials (list): the credentials to store.

        Side effects:
            Deletes every row, then inserts the given credentials.

        Raises:
            VaultDBError: if the database is closed or the write fails.
        """
        if self.connection is None:
            raise VaultDBError("The vault database is already closed.")
        rows = []
        for credential in credentials:
            rows.append((credential.service, credential.username,
                         credential.password))
        try:
            with self.connection:
                self.connection.execute(SQL_DELETE_ALL)
                self.connection.executemany(SQL_INSERT, rows)
        except sqlite3.Error as error:
            raise VaultDBError("Vault database error: " + str(error))

    def close(self):
        """Close the database connection if it is open.

        Side effects:
            Closes the connection and sets it to None.
        """
        if self.connection is not None:
            self.connection.close()
            self.connection = None

    def __del__(self):
        """Close the connection when the object is garbage collected."""
        self.close()


def rate_password(password):
    """Score a password from 0 to 5 using regex character checks.

    One point each for: minimum length, a lowercase letter, an
    uppercase letter, a digit, and a special character. A password
    found in the common-weak set is forced to a score of 0.

    Args:
        password (str): the password to rate.

    Returns:
        tuple: (score, label, feedback_list) where score is an int,
               label is a str from STRENGTH_LABELS, and feedback_list
               is a list of improvement tips (Module 5/6: list).
    """
    score = 0
    feedback = []

    if len(password) >= MIN_PASSWORD_LENGTH:
        score = score + POINTS_PER_RULE
    else:
        feedback.append("Use at least " + str(MIN_PASSWORD_LENGTH) +
                        " characters.")

    if re.search(HAS_LOWER, password):
        score = score + POINTS_PER_RULE
    else:
        feedback.append("Add a lowercase letter.")

    if re.search(HAS_UPPER, password):
        score = score + POINTS_PER_RULE
    else:
        feedback.append("Add an uppercase letter.")

    if re.search(HAS_DIGIT, password):
        score = score + POINTS_PER_RULE
    else:
        feedback.append("Add a number.")

    if re.search(HAS_SPECIAL, password):
        score = score + POINTS_PER_RULE
    else:
        feedback.append("Add a special character.")

    if password.lower() in COMMON_WEAK_PASSWORDS:
        score = 0
        feedback.append("This is a very common password. Pick another.")

    label = STRENGTH_LABELS[score]
    return (score, label, feedback)


def generate_password(length):
    """Build a random password that includes every character class.

    Args:
        length (int): how many characters the password should have.

    Returns:
        str: the generated password.
    """
    characters = []

    # Guarantee at least one of each class so the result is strong.
    characters.append(random.choice(LOWERCASE))
    characters.append(random.choice(UPPERCASE))
    characters.append(random.choice(DIGITS))
    characters.append(random.choice(SPECIAL))

    remaining = length - len(characters)
    for position in range(remaining):
        characters.append(random.choice(ALL_CHARACTERS))

    random.shuffle(characters)
    password = "".join(characters)
    return password


def analyze_breach_log(filename):
    """Scan a text file for email addresses using a regex.

    Args:
        filename (str): the path to the log file.

    Returns:
        tuple: (total_found, unique_count, domain_counts) where
               domain_counts is a dict of domain -> number of hits.
               Returns (0, 0, {}) if the file cannot be read.
    """
    total_found = 0
    unique_count = 0
    unique_emails = set()
    domain_counts = {}

    try:
        log_file = open(filename, "r")
        contents = log_file.read()
        log_file.close()
    except (FileNotFoundError, IOError):
        print("Could not open '" + filename + "'. Check the name.")
        return (total_found, unique_count, domain_counts)

    found_emails = re.findall(EMAIL_PATTERN, contents)
    total_found = len(found_emails)

    for email in found_emails:
        lowered = email.lower()
        unique_emails.add(lowered)
        domain = lowered.split("@")[EMAIL_DOMAIN_INDEX]
        if domain in domain_counts:
            domain_counts[domain] = domain_counts[domain] + 1
        else:
            domain_counts[domain] = POINTS_PER_RULE

    unique_count = len(unique_emails)
    return (total_found, unique_count, domain_counts)


def read_text_vault(filename):
    """Read credentials from an old-style vault.txt file.

    This is only used to move an existing text vault into SQLite.

    Args:
        filename (str): the text vault file path.

    Returns:
        list: a list of SecureCredential objects (empty if no file).
    """
    vault = []

    try:
        vault_file = open(filename, "r")
        lines = vault_file.readlines()
        vault_file.close()
    except (FileNotFoundError, IOError):
        return vault

    for line in lines:
        cleaned = line.strip()
        if cleaned != "":
            parts = cleaned.split(FIELD_SEPARATOR)
            if len(parts) == FIELD_COUNT:
                service, username, password = parts
                credential = SecureCredential(service, username, password)
                vault.append(credential)
    return vault


def open_vault_db(filename):
    """Open the vault database and print a clear message on failure.

    Args:
        filename (str): the SQLite database file path.

    Returns:
        VaultDB: the open database, or None if it could not be opened.

    Side effects:
        Prints an error message if the database cannot be opened.
    """
    database = None
    try:
        database = VaultDB(filename)
    except VaultDBError as error:
        print(error)
    return database


def migrate_text_vault(text_filename, db_filename):
    """Move credentials from an old vault.txt into the SQLite vault.

    The move only happens when the text file exists and the database
    is empty. Afterward the text file is renamed with MIGRATED_SUFFIX
    so it is kept as a backup but never imported twice.

    Args:
        text_filename (str): the old text vault file path.
        db_filename (str): the SQLite database file path.

    Returns:
        int: how many credentials were moved (0 if none).

    Side effects:
        Inserts rows into the database, renames the text file, and
        prints a message.
    """
    moved_count = 0
    if os.path.exists(text_filename):
        database = open_vault_db(db_filename)
        if database is not None:
            try:
                if database.count() == 0:
                    old_vault = read_text_vault(text_filename)
                    database.replace_all(old_vault)
                    moved_count = len(old_vault)
                    os.rename(text_filename, text_filename + MIGRATED_SUFFIX)
                    print("Moved " + str(moved_count) + " credential(s) from '" +
                          text_filename + "' into '" + db_filename + "'.")
            except (VaultDBError, OSError) as error:
                print("Could not move the old vault: " + str(error))
            database.close()
    return moved_count


def load_vault(filename):
    """Read every stored credential from the SQLite vault.

    Args:
        filename (str): the SQLite database file path.

    Returns:
        list: a list of SecureCredential objects (empty if the vault
              is empty or the database cannot be read).

    Side effects:
        Creates the database file if it does not exist yet. Prints a
        message if the database cannot be read.
    """
    vault = []
    database = open_vault_db(filename)
    if database is not None:
        try:
            vault = database.get_all_credentials()
        except VaultDBError as error:
            print(error)
        database.close()
    return vault


def save_credential(filename, credential):
    """Insert one credential into the SQLite vault.

    Args:
        filename (str): the SQLite database file path.
        credential (Credential): the credential to store.

    Returns:
        bool: True if the write worked, False otherwise.

    Side effects:
        Adds a row to the database. Prints a message on failure.
    """
    saved = False
    database = open_vault_db(filename)
    if database is not None:
        try:
            database.add_credential(credential)
            saved = True
        except VaultDBError as error:
            print(error)
        database.close()
    return saved


def save_vault(filename, vault):
    """Replace the whole SQLite vault with a list of credentials.

    Args:
        filename (str): the SQLite database file path.
        vault (list): the credentials to store.

    Returns:
        bool: True if the write worked, False otherwise.

    Side effects:
        Deletes and rewrites every row. Prints a message on failure.
    """
    saved = False
    database = open_vault_db(filename)
    if database is not None:
        try:
            database.replace_all(vault)
            saved = True
        except VaultDBError as error:
            print(error)
        database.close()
    return saved


def find_reused_password(vault, password):
    """Find which stored services already use a given password.

    Args:
        vault (list): the stored credentials.
        password (str): the password to look for.

    Returns:
        list: the service names that already use this password.
    """
    matches = []
    for credential in vault:
        if credential.password == password:
            matches.append(credential.service)
    return matches


def search_vault(vault, term):
    """Find credentials whose service name contains a search term.

    Args:
        vault (list): the stored credentials.
        term (str): the text to search for (case-insensitive).

    Returns:
        list: the credentials that match.
    """
    results = []
    lowered_term = term.lower()
    for credential in vault:
        if lowered_term in credential.service.lower():
            results.append(credential)
    return results


def delete_credential(filename, service):
    """Remove every credential for a service with a SQL DELETE.

    Args:
        filename (str): the SQLite database file path.
        service (str): the service name to remove (case-insensitive).

    Returns:
        int: how many credentials were removed (0 on error).

    Side effects:
        Deletes rows from the database. Prints a message on failure.
    """
    removed_count = 0
    database = open_vault_db(filename)
    if database is not None:
        try:
            removed_count = database.delete_service(service)
        except VaultDBError as error:
            print(error)
        database.close()
    return removed_count


def build_vault_dataframe(vault):
    """Load the vault into a pandas DataFrame (Module 10).

    Passwords are stored masked, so the report never shows them in
    full.

    Args:
        vault (list): the stored SecureCredential objects.

    Returns:
        pandas.DataFrame: one row per credential with the columns in
            REPORT_COLUMNS (empty, with those columns, if the vault is
            empty).
    """
    rows = []
    for credential in vault:
        rows.append({
            "service": credential.service,
            "username": credential.username,
            "masked": credential.masked_password(),
            "length": len(credential.password),
            "score": credential.strength_score,
            "label": credential.strength_label,
        })
    return pd.DataFrame(rows, columns=REPORT_COLUMNS)


def strength_label_order():
    """Return each strength label once, from weakest to strongest.

    Returns:
        list: the unique labels in STRENGTH_LABELS order.
    """
    ordered = []
    for score in sorted(STRENGTH_LABELS):
        label = STRENGTH_LABELS[score]
        if label not in ordered:
            ordered.append(label)
    return ordered


def summarize_vault(dataframe):
    """Calculate the Vault Report statistics with pandas.

    Args:
        dataframe (pandas.DataFrame): the vault from
            build_vault_dataframe().

    Returns:
        tuple: (average_length, label_counts, weakest) where
               average_length is a float (0.0 for an empty vault),
               label_counts is a dict of label -> count ordered weakest
               to strongest, and weakest is a DataFrame of up to
               WEAKEST_ENTRY_COUNT rows with the lowest scores.
    """
    average_length = 0.0
    label_counts = {}
    weakest = dataframe.head(0)

    if not dataframe.empty:
        average_length = float(dataframe["length"].mean())
        counts = dataframe["label"].value_counts()
        for label in strength_label_order():
            if label in counts.index:
                label_counts[label] = int(counts[label])
        weakest = dataframe.sort_values(by=WEAKEST_SORT_COLUMNS,
                                        kind="stable")
        weakest = weakest.head(WEAKEST_ENTRY_COUNT)

    return (average_length, label_counts, weakest)


def sha1_hash(password):
    """Return the uppercase SHA-1 hex digest of a password.

    Args:
        password (str): the password to hash.

    Returns:
        str: the 40-character uppercase SHA-1 hash.
    """
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def count_in_range_response(response_text, suffix):
    """Find a hash suffix in a Pwned Passwords range API response.

    Each response line looks like 'SUFFIX:COUNT'. Lines that do not
    match that shape are skipped.

    Args:
        response_text (str): the body returned by the range API.
        suffix (str): the uppercase hash characters after the prefix.

    Returns:
        int: how many times the password was leaked (0 if not listed).
    """
    count = 0
    for line in response_text.splitlines():
        parts = line.strip().split(RESPONSE_SEPARATOR)
        if len(parts) == RESPONSE_FIELD_COUNT:
            if parts[RESPONSE_SUFFIX_INDEX].upper() == suffix:
                try:
                    count = int(parts[RESPONSE_COUNT_INDEX])
                except ValueError:
                    count = 0
    return count


def check_pwned_password(password):
    """Ask Have I Been Pwned how often a password has been leaked.

    Uses k-anonymity: only the first HASH_PREFIX_LENGTH characters of
    the SHA-1 hash are sent. The API returns every suffix that shares
    that prefix, and the match is found locally, so neither the
    password nor its full hash ever leaves this computer.

    Args:
        password (str): the password to check.

    Returns:
        tuple: (count, error_message). On success count is an int
               (0 if never leaked) and error_message is "". On failure
               count is None and error_message explains what went wrong.

    Side effects:
        Sends one HTTPS request to the Pwned Passwords API.
    """
    full_hash = sha1_hash(password)
    prefix = full_hash[:HASH_PREFIX_LENGTH]
    suffix = full_hash[HASH_PREFIX_LENGTH:]
    count = None
    error_message = ""

    try:
        response = requests.get(PWNED_API_URL + prefix, headers=API_HEADERS,
                                timeout=REQUEST_TIMEOUT_SECONDS)
        response.raise_for_status()
        count = count_in_range_response(response.text, suffix)
    except requests.exceptions.Timeout:
        error_message = ("The breach check timed out after " +
                         str(REQUEST_TIMEOUT_SECONDS) +
                         " seconds. Please try again later.")
    except requests.exceptions.ConnectionError:
        error_message = ("Could not reach the Have I Been Pwned API. "
                         "Check your internet connection.")
    except requests.exceptions.HTTPError as error:
        error_message = ("The Have I Been Pwned API returned an error (" +
                         str(error) + ").")
    except requests.exceptions.RequestException as error:
        error_message = "The breach check failed: " + str(error)

    return (count, error_message)


def service_sort_key(credential):
    """Return the key used to sort credentials by service name.

    Args:
        credential (Credential): the credential to sort.

    Returns:
        str: the lowercase service name.
    """
    return credential.service.lower()


def get_non_empty_text(prompt):
    """Ask for text input and keep asking until it is not blank.

    Args:
        prompt (str): the message shown to the user.

    Returns:
        str: the entered text with surrounding spaces removed.
    """
    valid = False
    text = ""
    while not valid:
        text = input(prompt).strip()
        if text != "":
            valid = True
        else:
            print("This cannot be blank. Please try again.")
    return text


def get_generate_length():
    """Ask for a password length within the allowed range.

    Returns:
        int: a valid length between the min and max constants.
    """
    valid = False
    length = DEFAULT_GENERATE_LENGTH
    prompt = ("Length (" + str(MIN_GENERATE_LENGTH) + " to " +
              str(MAX_GENERATE_LENGTH) + "): ")
    while not valid:
        try:
            length = int(input(prompt))
            if MIN_GENERATE_LENGTH <= length <= MAX_GENERATE_LENGTH:
                valid = True
            else:
                print("Please enter a number in the allowed range.")
        except ValueError:
            print("That is not a whole number. Please try again.")
    return length


def display_menu():
    """Print the main menu (Module 1/2: formatted output)."""
    print("")
    print("=" * LINE_WIDTH)
    print("PASSWORD SECURITY TOOLKIT".center(LINE_WIDTH))
    print("=" * LINE_WIDTH)
    print(str(MENU_CHECK) + ") Check a password's strength")
    print(str(MENU_GENERATE) + ") Generate a strong password")
    print(str(MENU_SAVE) + ") Save a credential to the vault")
    print(str(MENU_VIEW) + ") View the vault")
    print(str(MENU_SEARCH) + ") Search the vault by service")
    print(str(MENU_DELETE) + ") Delete a credential")
    print(str(MENU_ANALYZE) + ") Analyze a breach log file")
    print(str(MENU_REPORT) + ") Vault Report (password statistics)")
    print(str(MENU_BREACH) + ") Breach Check (Have I Been Pwned)")
    print(str(MENU_EXIT) + ") Exit")
    print("-" * LINE_WIDTH)


def get_menu_choice():
    """Show the menu and return a valid menu number.

    On any invalid entry the entire menu is redisplayed before
    asking again.

    Returns:
        int: one of the VALID_MENU_OPTIONS.
    """
    valid = False
    choice = MENU_EXIT
    while not valid:
        display_menu()
        try:
            choice = int(input("Choose an option: "))
            if choice in VALID_MENU_OPTIONS:
                valid = True
            else:
                print("Invalid option. Please pick from the menu.")
        except ValueError:
            print("Please enter a number from the menu.")
    return choice


def do_check_password():
    """Handle the 'check password strength' menu action."""
    password = get_non_empty_text("Enter a password to check: ")
    score, label, feedback = rate_password(password)
    print("")
    print("Strength score: " + str(score) + " of " +
          str(len(STRENGTH_LABELS) - POINTS_PER_RULE))
    print("Rating: " + label)
    if len(feedback) == 0:
        print("Great password. No weaknesses found.")
    else:
        print("Suggestions to improve it:")
        for tip in feedback:
            print("  - " + tip)


def do_generate_password():
    """Handle the 'generate password' menu action."""
    length = get_generate_length()
    new_password = generate_password(length)
    score, label, feedback = rate_password(new_password)
    print("")
    print("Generated password: " + new_password)
    print("Rating: " + label)


def do_save_credential():
    """Handle the 'save credential' menu action."""
    service = get_non_empty_text("Service or website: ")
    username = get_non_empty_text("Username: ")
    password = get_non_empty_text("Password: ")

    # Warn the user if this password is already used elsewhere.
    existing_vault = load_vault(VAULT_DB_FILE)
    reused = find_reused_password(existing_vault, password)
    if len(reused) > 0:
        print("Warning: you already use this password for: " +
              ", ".join(reused))

    credential = SecureCredential(service, username, password)
    saved = save_credential(VAULT_DB_FILE, credential)
    if saved:
        print("Saved. Stored as: " + str(credential))


def do_view_vault():
    """Handle the 'view vault' menu action (sorted by service)."""
    vault = load_vault(VAULT_DB_FILE)
    print("")
    if len(vault) == 0:
        print("The vault is empty. Save a credential first.")
    else:
        sorted_vault = sorted(vault, key=service_sort_key)
        print("Stored credentials (" + str(len(sorted_vault)) + "):")
        for credential in sorted_vault:
            print("  " + str(credential))


def do_search_vault():
    """Handle the 'search vault' menu action."""
    term = get_non_empty_text("Service to search for: ")
    vault = load_vault(VAULT_DB_FILE)
    results = search_vault(vault, term)
    print("")
    if len(results) == 0:
        print("No stored services match '" + term + "'.")
    else:
        print("Matches (" + str(len(results)) + "):")
        for credential in results:
            print("  " + str(credential))


def do_delete_credential():
    """Handle the 'delete credential' menu action."""
    service = get_non_empty_text("Service to delete: ")
    removed_count = delete_credential(VAULT_DB_FILE, service)
    print("")
    if removed_count == 0:
        print("No stored credential for '" + service + "'.")
    else:
        print("Removed " + str(removed_count) +
              " credential(s) for '" + service + "'.")


def do_analyze_log():
    """Handle the 'analyze breach log' menu action."""
    filename = get_non_empty_text("Log file name: ")
    total, unique_count, domain_counts = analyze_breach_log(filename)
    print("")
    print("Total emails found: " + str(total))
    print("Unique emails found: " + str(unique_count))
    if len(domain_counts) > 0:
        print("Emails by domain:")
        for domain in domain_counts:
            print("  " + domain + ": " + str(domain_counts[domain]))


def do_vault_report():
    """Handle the 'Vault Report' menu action (Module 10: pandas).

    Side effects:
        Reads the vault database and prints the report.
    """
    vault = load_vault(VAULT_DB_FILE)
    print("")
    if len(vault) == 0:
        print("The vault is empty. Save a credential first.")
    else:
        dataframe = build_vault_dataframe(vault)
        average_length, label_counts, weakest = summarize_vault(dataframe)
        print("VAULT REPORT".center(LINE_WIDTH))
        print("-" * LINE_WIDTH)
        print("Credentials stored: " + str(len(dataframe)))
        print("Average password length: " +
              str(round(average_length, AVERAGE_DECIMAL_PLACES)))
        print("Count per strength label:")
        for label in label_counts:
            print("  " + label + ": " + str(label_counts[label]))
        print("Weakest entries:")
        print(weakest[WEAKEST_DISPLAY_COLUMNS].to_string(index=False))


def do_breach_check():
    """Handle the 'Breach Check' menu action (Module 12: web data).

    Side effects:
        Sends one request to the Pwned Passwords API and prints the
        result or a clear error message.
    """
    password = get_non_empty_text("Enter a password to check for leaks: ")
    print("Checking... only the first " + str(HASH_PREFIX_LENGTH) +
          " characters of the password's SHA-1 hash are sent.")
    count, error_message = check_pwned_password(password)
    print("")
    if count is None:
        print("Breach check unavailable: " + error_message)
    elif count > 0:
        print("WARNING: this password has appeared " + format(count, ",") +
              " time(s) in known data breaches. Do not use it.")
    else:
        print("Good news: this password was not found in any known breach.")


def main():
    """Run the toolkit menu until the user chooses to exit."""
    print("Welcome to the Password Security Toolkit.")
    migrate_text_vault(LEGACY_VAULT_FILE, VAULT_DB_FILE)
    running = True
    while running:
        choice = get_menu_choice()
        if choice == MENU_CHECK:
            do_check_password()
        elif choice == MENU_GENERATE:
            do_generate_password()
        elif choice == MENU_SAVE:
            do_save_credential()
        elif choice == MENU_VIEW:
            do_view_vault()
        elif choice == MENU_SEARCH:
            do_search_vault()
        elif choice == MENU_DELETE:
            do_delete_credential()
        elif choice == MENU_ANALYZE:
            do_analyze_log()
        elif choice == MENU_REPORT:
            do_vault_report()
        elif choice == MENU_BREACH:
            do_breach_check()
        elif choice == MENU_EXIT:
            running = False

    print("Goodbye. Stay secure.")


if __name__ == "__main__":
    main()
