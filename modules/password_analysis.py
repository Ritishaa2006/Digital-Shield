import re


def analyze_password(password):

    score = 0
    suggestions = []

    # LENGTH CHECK

    if len(password) >= 8:
        score += 2
    else:
        suggestions.append("Use at least 8 characters.")

    if len(password) >= 12:
        score += 1

    # UPPERCASE CHECK

    if re.search(r"[A-Z]", password):
        score += 1
    else:
        suggestions.append("Add at least one uppercase letter.")

    # LOWERCASE CHECK

    if re.search(r"[a-z]", password):
        score += 1
    else:
        suggestions.append("Add at least one lowercase letter.")

    # DIGIT CHECK

    if re.search(r"[0-9]", password):
        score += 1
    else:
        suggestions.append("Add at least one number.")

    # SPECIAL CHARACTER CHECK

    if re.search(r"[^A-Za-z0-9]", password):
        score += 1
    else:
        suggestions.append("Add at least one special character.")

    # PASSWORD STRENGTH

    if score <= 2:
        strength = "Weak"

    elif score <= 4:
        strength = "Medium"

    else:
        strength = "Strong"

    # RESULT

    return {
        "score": score,
        "strength": strength,
        "suggestions": suggestions
    }