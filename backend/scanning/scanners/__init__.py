from .base import ScannedResource, ScanError

__all__ = ["ScannedResource", "ScanError", "get_scanner"]


def get_scanner(mode, region=None):
    """Return the scanner for 'demo' or 'aws' mode."""
    if mode == "demo":
        from .demo import DemoScanner

        return DemoScanner()
    if mode == "aws":
        from .aws import AwsScanner

        return AwsScanner(region=region)
    raise ScanError(f"Unknown scan mode '{mode}'. Use 'demo' or 'aws'.")
