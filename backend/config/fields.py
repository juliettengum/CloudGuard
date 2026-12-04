from rest_framework import serializers


class CaseInsensitiveChoiceField(serializers.ChoiceField):
    """Accept choices in any capitalization ("critical", "CRITICAL", "Critical")
    and store the official value ("Critical")."""

    def to_internal_value(self, data):
        if isinstance(data, str):
            for value in self.choices:
                if str(value).lower() == data.strip().lower():
                    return value
        return super().to_internal_value(data)
