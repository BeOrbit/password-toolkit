# Javon Mentore
# IS 241
# 10/25/26
#
# FINAL PROJECT: Password Security Toolkit
#
# A menu-driven program that helps a user check password strength,
# generate strong passwords, store credentials in a simple text vault,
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

import random
import re
import string

# ----- Menu option constants -----
MENU_CHECK = 1
MENU_GENERATE = 2
MENU_SAVE = 3
MENU_VIEW = 4
MENU_SEARCH = 5
MENU_DELETE = 6
MENU_ANALYZE = 7
MENU_EXIT = 8
VALID_MENU_OPTIONS = (MENU_CHECK, MENU_GENERATE, MENU_SAVE, MENU_VIEW,
                      MENU_SEARCH, MENU_DELETE, MENU_ANALYZE, MENU_EXIT)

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
VAULT_FILE = "vault.txt"
FIELD_SEPARATOR = "|"
FIELD_COUNT = 3
EMAIL_DOMAIN_INDEX = 1
LINE_WIDTH = 60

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


def load_vault(filename):
    """Read stored credentials from the vault file.

    Args:
        filename (str): the vault file path.

    Returns:
        list: a list of SecureCredential objects (empty if no file yet).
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


def save_credential(filename, credential):
    """Append one credential to the vault file.

    Args:
        filename (str): the vault file path.
        credential (Credential): the credential to store.

    Returns:
        bool: True if the write worked, False otherwise.
    """
    saved = False
    try:
        vault_file = open(filename, "a")
        vault_file.write(credential.to_record() + "\n")
        vault_file.close()
        saved = True
    except IOError:
        print("Could not write to the vault file.")
    return saved


def save_vault(filename, vault):
    """Overwrite the vault file with a whole list of credentials.

    Args:
        filename (str): the vault file path.
        vault (list): the credentials to write.

    Returns:
        bool: True if the write worked, False otherwise.
    """
    saved = False
    try:
        vault_file = open(filename, "w")
        for credential in vault:
            vault_file.write(credential.to_record() + "\n")
        vault_file.close()
        saved = True
    except IOError:
        print("Could not write to the vault file.")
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
    """Remove every credential for a service and rewrite the file.

    Args:
        filename (str): the vault file path.
        service (str): the service name to remove (case-insensitive).

    Returns:
        int: how many credentials were removed.
    """
    vault = load_vault(filename)
    kept = []
    removed_count = 0
    lowered_service = service.lower()

    for credential in vault:
        if credential.service.lower() == lowered_service:
            removed_count = removed_count + POINTS_PER_RULE
        else:
            kept.append(credential)

    save_vault(filename, kept)
    return removed_count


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
    existing_vault = load_vault(VAULT_FILE)
    reused = find_reused_password(existing_vault, password)
    if len(reused) > 0:
        print("Warning: you already use this password for: " +
              ", ".join(reused))

    credential = SecureCredential(service, username, password)
    saved = save_credential(VAULT_FILE, credential)
    if saved:
        print("Saved. Stored as: " + str(credential))


def do_view_vault():
    """Handle the 'view vault' menu action (sorted by service)."""
    vault = load_vault(VAULT_FILE)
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
    vault = load_vault(VAULT_FILE)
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
    removed_count = delete_credential(VAULT_FILE, service)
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


def main():
    """Run the toolkit menu until the user chooses to exit."""
    print("Welcome to the Password Security Toolkit.")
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
        elif choice == MENU_EXIT:
            running = False

    print("Goodbye. Stay secure.")


if __name__ == "__main__":
    main()
