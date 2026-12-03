"""Risk scoring for cloud resources (US-04).

Each resource gets a score from 0 to 100 based on four factors.
The weights add up to 100, so a resource with every risk factor
scores 100.

| Factor                          | Points |
|---------------------------------|--------|
| Publicly accessible             | 35     |
| Production environment          | 25     |
| (Staging environment)           | (10)   |
| Data is not encrypted           | 20     |
| Holds sensitive data            | 20     |

Levels: 0-24 Low, 25-49 Medium, 50-74 High, 75-100 Critical.
"""

PUBLIC_POINTS = 35
ENVIRONMENT_POINTS = {"production": 25, "staging": 10, "development": 0}
UNENCRYPTED_POINTS = 20
SENSITIVE_DATA_POINTS = 20

LOW = "Low"
MEDIUM = "Medium"
HIGH = "High"
CRITICAL = "Critical"
RISK_LEVELS = [(LOW, LOW), (MEDIUM, MEDIUM), (HIGH, HIGH), (CRITICAL, CRITICAL)]


def calculate_risk_score(environment, is_public, is_encrypted, has_sensitive_data):
    """Return a risk score from 0 to 100."""
    score = ENVIRONMENT_POINTS.get(environment, 0)
    if is_public:
        score += PUBLIC_POINTS
    if not is_encrypted:
        score += UNENCRYPTED_POINTS
    if has_sensitive_data:
        score += SENSITIVE_DATA_POINTS
    return min(score, 100)


def risk_level_for(score):
    """Convert a 0-100 score into Low, Medium, High or Critical."""
    if score >= 75:
        return CRITICAL
    if score >= 50:
        return HIGH
    if score >= 25:
        return MEDIUM
    return LOW
