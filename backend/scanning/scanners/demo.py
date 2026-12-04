from .base import ScannedResource

DEMO_ACCOUNT = "123456789012"


class DemoScanner:
    """Returns realistic sample AWS resources so CloudGuard can be tried without an AWS account."""

    mode = "demo"
    region = "us-east-1"

    def scan(self):
        arn = f"arn:aws:{{}}:us-east-1:{DEMO_ACCOUNT}:{{}}"
        return [
            ScannedResource(
                cloud_id="arn:aws:s3:::acme-customer-exports",
                name="acme-customer-exports",
                resource_type="S3",
                environment="production",
                is_public=True,
                is_encrypted=False,
                has_sensitive_data=True,
                description="Demo: public bucket containing customer exports.",
            ),
            ScannedResource(
                cloud_id="arn:aws:s3:::acme-website-assets",
                name="acme-website-assets",
                resource_type="S3",
                environment="production",
                is_public=True,
                is_encrypted=True,
                has_sensitive_data=False,
                description="Demo: public bucket for website images.",
            ),
            ScannedResource(
                cloud_id=arn.format("ec2", "instance/i-0abc123demo0001"),
                name="web-server-prod",
                resource_type="EC2",
                environment="production",
                is_public=True,
                is_encrypted=True,
                has_sensitive_data=False,
                description="Demo: public web server.",
            ),
            ScannedResource(
                cloud_id=arn.format("ec2", "instance/i-0abc123demo0002"),
                name="build-agent-dev",
                resource_type="EC2",
                environment="development",
                is_public=False,
                is_encrypted=False,
                has_sensitive_data=False,
                description="Demo: internal build server.",
            ),
            ScannedResource(
                cloud_id=arn.format("rds", "db:customers-db"),
                name="customers-db",
                resource_type="RDS",
                environment="production",
                is_public=False,
                is_encrypted=True,
                has_sensitive_data=True,
                description="Demo: private customer database.",
            ),
            ScannedResource(
                cloud_id=arn.format("lambda", "function:invoice-generator"),
                name="invoice-generator",
                resource_type="LAMBDA",
                environment="staging",
                is_public=True,
                is_encrypted=True,
                has_sensitive_data=False,
                description="Demo: function with a public URL.",
            ),
        ]
