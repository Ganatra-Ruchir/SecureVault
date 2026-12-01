"""Offline random password generation. No network or secret logging."""
import math
import secrets
import string


class PasswordGenerator:
    lowercase = string.ascii_lowercase
    uppercase = string.ascii_uppercase
    digits = string.digits
    symbols = "!@#$%^&*()_+-=[]{}|;:,.<>?"

    def generate(self, length=24, use_lowercase=True, use_uppercase=True,
                 use_digits=True, use_symbols=True, exclude_chars=""):
        """Uniform sampling conditioned on at least one from each selected class."""
        if type(length) is not int or not 12 <= length <= 256:
            raise ValueError("Length must be between 12 and 256")
        if not isinstance(exclude_chars, str):
            raise TypeError("Exclusions must be text")
        groups = [
            "".join(c for c in chars if c not in exclude_chars)
            for enabled, chars in (
                (use_lowercase, self.lowercase), (use_uppercase, self.uppercase),
                (use_digits, self.digits), (use_symbols, self.symbols)
            ) if enabled
        ]
        if not groups or any(not g for g in groups):
            raise ValueError("Each selected character class must remain available")
        alphabet = "".join(groups)
        if len(alphabet) < 10:
            raise ValueError("Select at least ten distinct characters")
        # Bounded rejection sampling avoids biased forced-position choices.
        for _ in range(4096):
            candidate = "".join(secrets.choice(alphabet) for _ in range(length))
            if all(any(c in group for c in candidate) for group in groups):
                return candidate
        raise RuntimeError("Unable to satisfy character constraints; choose a larger alphabet")

    def generate_passphrase(self, word_count=6, separator="-", *, words=None):
        """Require an explicit, trusted, large wordlist rather than a tiny fallback."""
        if type(word_count) is not int or not 6 <= word_count <= 20:
            raise ValueError("Choose 6 to 20 words")
        if not isinstance(separator, str) or not separator or len(separator) > 8:
            raise ValueError("Choose a nonempty separator of at most eight characters")
        if words is None or isinstance(words, (str, bytes)):
            raise ValueError("Provide a trusted list of at least 7776 unique words")
        pool = tuple(words)
        if any(not isinstance(w, str) or not w or not w.isalpha() or separator in w for w in pool):
            raise ValueError("Words must be nonempty alphabetic strings without the separator")
        if len(set(pool)) != len(pool) or not 7776 <= len(pool) <= 100000:
            raise ValueError("Provide 7776 to 100000 distinct words")
        return separator.join(secrets.choice(pool) for _ in range(word_count))

    @staticmethod
    def passphrase_entropy(word_count, list_size):
        """Entropy only for independent uniform draws from a known unique list."""
        if type(word_count) is not int or type(list_size) is not int or word_count < 1 or list_size < 2:
            raise ValueError("Invalid generator parameters")
        return word_count * math.log2(list_size)

    def check_strength(self, password):
        """Length screening, not a guessability or breach check."""
        if not isinstance(password, str):
            raise TypeError("Password must be text")
        feedback = []
        if len(password) < 15:
            feedback.append("Use at least 15 characters where supported")
        if password and len(set(password)) == 1:
            feedback.append("Avoid repeated single characters")
        return {
            "length": len(password),
            "strength": "needs review" if feedback else "length check passed",
            "feedback": feedback,
            "note": "Length alone does not establish strength; use unique random passwords."
        }


def load_eff_wordlist(path):
    """Load an explicitly selected local EFF long-list file; never fetch it."""
    from pathlib import Path
    with Path(path).open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("Wordlist exceeds size limit")
    mapping = {}
    for line in raw.decode("utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ValueError("Expected one dice code and word per line")
        code, word = parts
        if len(code) != 5 or any(c not in "123456" for c in code) or code in mapping or not word.isalpha():
            raise ValueError("Invalid or duplicate dice code/word")
        mapping[code] = word
    if len(mapping) != 7776 or len(set(mapping.values())) != 7776:
        raise ValueError("Expected all 7776 unique codes and words")
    return tuple(mapping.values())
