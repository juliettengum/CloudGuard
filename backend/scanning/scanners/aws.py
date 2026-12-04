"""Scan a real AWS account (read-only) for S3 buckets, EC2 instances, RDS databases
and Lambda functions, and check whether each one is public and encrypted.

Credentials are read by boto3 from the environment (AWS_ACCESS_KEY_ID and
AWS_SECRET_ACCESS_KEY in backend/.env) or from your AWS CLI profile. Use an IAM
user with only the AWS-managed "SecurityAudit" (read-only) policy.
"""

from .base import ScanError, ScannedResource, environment_from_tags, sensitive_from_tags

PUBLIC_GRANTEES = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}


def _error_code(error):
    return getattr(error, "response", {}).get("Error", {}).get("Code", "")


def _tags_from_list(tag_list):
    return {tag["Key"]: tag["Value"] for tag in tag_list or []}


class AwsScanner:
    mode = "aws"

    def __init__(self, region=None, client_factory=None):
        self.region = region or "us-east-1"
        self._client_factory = client_factory
        self._clients = {}

    # --- AWS clients -----------------------------------------------------------
    def client(self, service):
        if service not in self._clients:
            if self._client_factory is not None:
                self._clients[service] = self._client_factory(service)
            else:
                try:
                    import boto3
                except ImportError as exc:
                    raise ScanError("The boto3 package is not installed. Run: pip install -r requirements.txt") from exc
                self._clients[service] = boto3.session.Session(region_name=self.region).client(service)
        return self._clients[service]

    # --- Scan ---------------------------------------------------------------------
    def scan(self):
        from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

        try:
            account_id = self.client("sts").get_caller_identity()["Account"]
            return [
                *self.scan_s3(),
                *self.scan_ec2(account_id),
                *self.scan_rds(),
                *self.scan_lambda(),
            ]
        except NoCredentialsError as exc:
            raise ScanError("No AWS credentials found. Add AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY to .env.") from exc
        except ClientError as exc:
            code = _error_code(exc)
            if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
                raise ScanError(
                    "AWS denied access. Give the scanning user the read-only 'SecurityAudit' policy."
                ) from exc
            if code in ("InvalidClientTokenId", "SignatureDoesNotMatch", "ExpiredToken"):
                raise ScanError("The AWS credentials are invalid or expired.") from exc
            raise ScanError(f"AWS returned an error: {code or exc}") from exc
        except BotoCoreError as exc:
            raise ScanError(f"Could not connect to AWS: {exc}") from exc
        except ScanError:
            raise
        except Exception as exc:  # Unexpected responses (for example, a network proxy) must not crash the app.
            raise ScanError(f"Unexpected error while scanning AWS: {type(exc).__name__}") from exc

    # --- S3 -----------------------------------------------------------------------
    def scan_s3(self):
        from botocore.exceptions import ClientError

        s3 = self.client("s3")
        found = []
        for bucket in s3.list_buckets().get("Buckets", []):
            name = bucket["Name"]

            try:
                tags = _tags_from_list(s3.get_bucket_tagging(Bucket=name)["TagSet"])
            except ClientError as exc:
                if _error_code(exc) != "NoSuchTagSet":
                    raise
                tags = {}

            found.append(ScannedResource(
                cloud_id=f"arn:aws:s3:::{name}",
                name=name,
                resource_type="S3",
                environment=environment_from_tags(tags),
                is_public=self._bucket_is_public(s3, name),
                is_encrypted=self._bucket_is_encrypted(s3, name),
                has_sensitive_data=sensitive_from_tags(tags),
                description="Discovered by AWS scan.",
            ))
        return found

    def _bucket_is_public(self, s3, name):
        from botocore.exceptions import ClientError

        # If all four "Block Public Access" settings are on, the bucket cannot be public.
        try:
            block = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            if all(block.get(key) for key in
                   ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")):
                return False
        except ClientError as exc:
            if _error_code(exc) != "NoSuchPublicAccessBlockConfiguration":
                raise

        try:
            if s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"]:
                return True
        except ClientError as exc:
            if _error_code(exc) != "NoSuchBucketPolicy":
                raise

        grants = s3.get_bucket_acl(Bucket=name).get("Grants", [])
        return any(grant.get("Grantee", {}).get("URI") in PUBLIC_GRANTEES for grant in grants)

    def _bucket_is_encrypted(self, s3, name):
        from botocore.exceptions import ClientError

        try:
            rules = s3.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"]
            return len(rules) > 0
        except ClientError as exc:
            if _error_code(exc) == "ServerSideEncryptionConfigurationNotFoundError":
                return False
            raise

    # --- EC2 ----------------------------------------------------------------------
    def scan_ec2(self, account_id):
        ec2 = self.client("ec2")
        instances = []
        for page in ec2.get_paginator("describe_instances").paginate():
            for reservation in page.get("Reservations", []):
                for instance in reservation.get("Instances", []):
                    if instance.get("State", {}).get("Name") != "terminated":
                        instances.append(instance)

        volume_ids = [
            mapping["Ebs"]["VolumeId"]
            for instance in instances
            for mapping in instance.get("BlockDeviceMappings", [])
            if "Ebs" in mapping
        ]
        encrypted = {}
        if volume_ids:
            for volume in ec2.describe_volumes(VolumeIds=volume_ids).get("Volumes", []):
                encrypted[volume["VolumeId"]] = volume.get("Encrypted", False)

        found = []
        for instance in instances:
            tags = _tags_from_list(instance.get("Tags"))
            instance_id = instance["InstanceId"]
            volumes = [m["Ebs"]["VolumeId"] for m in instance.get("BlockDeviceMappings", []) if "Ebs" in m]
            found.append(ScannedResource(
                cloud_id=f"arn:aws:ec2:{self.region}:{account_id}:instance/{instance_id}",
                name=tags.get("Name", instance_id),
                resource_type="EC2",
                environment=environment_from_tags(tags),
                is_public=bool(instance.get("PublicIpAddress")),
                # Every attached disk must be encrypted.
                is_encrypted=bool(volumes) and all(encrypted.get(v, False) for v in volumes),
                has_sensitive_data=sensitive_from_tags(tags),
                description="Discovered by AWS scan.",
            ))
        return found

    # --- RDS ----------------------------------------------------------------------
    def scan_rds(self):
        rds = self.client("rds")
        found = []
        for page in rds.get_paginator("describe_db_instances").paginate():
            for db in page.get("DBInstances", []):
                tags = _tags_from_list(db.get("TagList"))
                found.append(ScannedResource(
                    cloud_id=db["DBInstanceArn"],
                    name=db["DBInstanceIdentifier"],
                    resource_type="RDS",
                    environment=environment_from_tags(tags),
                    is_public=bool(db.get("PubliclyAccessible")),
                    is_encrypted=bool(db.get("StorageEncrypted")),
                    has_sensitive_data=sensitive_from_tags(tags),
                    description="Discovered by AWS scan.",
                ))
        return found

    # --- Lambda ---------------------------------------------------------------------
    def scan_lambda(self):
        from botocore.exceptions import ClientError

        lam = self.client("lambda")
        found = []
        for page in lam.get_paginator("list_functions").paginate():
            for function in page.get("Functions", []):
                name = function["FunctionName"]
                arn = function["FunctionArn"]
                try:
                    # A function URL with no authentication can be called by anyone.
                    is_public = lam.get_function_url_config(FunctionName=name).get("AuthType") == "NONE"
                except ClientError as exc:
                    if _error_code(exc) != "ResourceNotFoundException":
                        raise
                    is_public = False
                tags = lam.list_tags(Resource=arn).get("Tags", {})
                found.append(ScannedResource(
                    cloud_id=arn,
                    name=name,
                    resource_type="LAMBDA",
                    environment=environment_from_tags(tags),
                    is_public=is_public,
                    is_encrypted=True,  # Lambda encrypts function code and settings at rest.
                    has_sensitive_data=sensitive_from_tags(tags),
                    description="Discovered by AWS scan.",
                ))
        return found
