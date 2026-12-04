from dataclasses import dataclass

ENVIRONMENT_TAG_VALUES = {
    "prod": "production",
    "production": "production",
    "stage": "staging",
    "staging": "staging",
    "dev": "development",
    "development": "development",
    "test": "development",
}
SENSITIVE_CLASSIFICATIONS = {"confidential", "sensitive", "restricted", "pii", "secret"}


class ScanError(Exception):
    """A scan could not be completed (for example, missing AWS credentials)."""


@dataclass
class ScannedResource:
    """One cloud resource found by a scanner, in CloudGuard's terms."""

    cloud_id: str
    name: str
    resource_type: str
    environment: str
    is_public: bool
    is_encrypted: bool
    has_sensitive_data: bool
    description: str = ""


def environment_from_tags(tags):
    """Read the Environment tag. Untagged resources are treated as production (safer)."""
    value = str(tags.get("Environment", tags.get("environment", ""))).strip().lower()
    return ENVIRONMENT_TAG_VALUES.get(value, "production")


def sensitive_from_tags(tags):
    """A DataClassification tag such as 'Confidential' or 'PII' marks sensitive data."""
    value = str(tags.get("DataClassification", tags.get("data-classification", ""))).strip().lower()
    return value in SENSITIVE_CLASSIFICATIONS
