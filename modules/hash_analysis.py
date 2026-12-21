import hashlib


def generate_text_hash(text):
    """
    Generate SHA-256 hash of the given text.
    """
    text_bytes = text.encode("utf-8")
    hash_value = hashlib.sha256(text_bytes).hexdigest()

    return hash_value


def verify_text_integrity(original_text, modified_text):
    """
    Compare SHA-256 hashes of two text inputs.
    """

    original_hash = generate_text_hash(original_text)
    modified_hash = generate_text_hash(modified_text)

    if original_hash == modified_hash:
        return {
            "status": "Verified",
            "message": "Text integrity verified. No changes detected.",
            "original_hash": original_hash,
            "modified_hash": modified_hash
        }

    else:
        return {
            "status": "Compromised",
            "message": "Text has been modified. Integrity check failed.",
            "original_hash": original_hash,
            "modified_hash": modified_hash
        }