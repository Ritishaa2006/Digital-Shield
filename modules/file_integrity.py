import hashlib


def generate_file_hash(file_data):
    """
    Generate SHA-256 hash of uploaded file.
    """
    sha256_hash = hashlib.sha256()
    sha256_hash.update(file_data)

    return sha256_hash.hexdigest()


def verify_file_integrity(original_hash, uploaded_file_data):
    """
    Compare original hash with the newly generated hash.
    """

    new_hash = generate_file_hash(uploaded_file_data)

    if original_hash == new_hash:
        return {
            "status": "Verified",
            "message": "File integrity verified. No changes detected.",
            "original_hash": original_hash,
            "new_hash": new_hash
        }

    else:
        return {
            "status": "Compromised",
            "message": "File has been modified. Integrity check failed.",
            "original_hash": original_hash,
            "new_hash": new_hash
        }