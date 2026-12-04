from unittest import mock

import boto3
from botocore.exceptions import NoCredentialsError
from botocore.stub import Stubber
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.test import SimpleTestCase, override_settings
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APITestCase

from accounts.roles import ADMIN, ANALYST
from audit.models import AuditLog
from resources.models import CloudResource

from .models import ScanRun
from .scanners import ScanError, get_scanner
from .scanners.aws import AwsScanner
from .scanners.base import environment_from_tags, sensitive_from_tags

User = get_user_model()
ACCOUNT = "111122223333"


class FakeAws:
    """Real boto3 clients with every AWS response stubbed, so no network calls are made."""

    def __init__(self):
        session = boto3.session.Session(
            aws_access_key_id="test", aws_secret_access_key="test", region_name="us-east-1"
        )
        self.clients = {name: session.client(name) for name in ("sts", "s3", "ec2", "rds", "lambda")}
        self.stubs = {name: Stubber(client) for name, client in self.clients.items()}
        for stub in self.stubs.values():
            stub.activate()

    def factory(self, service):
        return self.clients[service]

    def respond(self, service, method, response, params=None):
        self.stubs[service].add_response(method, response, params)

    def fail(self, service, method, code, params=None):
        self.stubs[service].add_client_error(method, service_error_code=code, expected_params=params)

    def assert_all_used(self):
        for stub in self.stubs.values():
            stub.assert_no_pending_responses()


def stub_full_account(aws):
    """A small AWS account with one resource of each type."""
    aws.respond("sts", "get_caller_identity", {"Account": ACCOUNT, "Arn": "arn:aws:iam::x:user/scan", "UserId": "x"})

    # S3: a public, unencrypted bucket tagged as confidential production data
    aws.respond("s3", "list_buckets", {"Buckets": [{"Name": "exports"}]})
    aws.respond("s3", "get_bucket_tagging", {"TagSet": [
        {"Key": "Environment", "Value": "prod"}, {"Key": "DataClassification", "Value": "Confidential"},
    ]}, {"Bucket": "exports"})
    aws.fail("s3", "get_public_access_block", "NoSuchPublicAccessBlockConfiguration", {"Bucket": "exports"})
    aws.respond("s3", "get_bucket_policy_status", {"PolicyStatus": {"IsPublic": True}}, {"Bucket": "exports"})
    aws.fail("s3", "get_bucket_encryption", "ServerSideEncryptionConfigurationNotFoundError", {"Bucket": "exports"})

    # EC2: a dev instance with a public IP and an unencrypted disk
    aws.respond("ec2", "describe_instances", {"Reservations": [{"Instances": [{
        "InstanceId": "i-001", "PublicIpAddress": "203.0.113.10", "State": {"Name": "running"},
        "Tags": [{"Key": "Name", "Value": "build-box"}, {"Key": "Environment", "Value": "dev"}],
        "BlockDeviceMappings": [{"DeviceName": "/dev/xvda", "Ebs": {"VolumeId": "vol-1"}}],
    }, {
        "InstanceId": "i-dead", "State": {"Name": "terminated"},
    }]}]})
    aws.respond("ec2", "describe_volumes", {"Volumes": [{"VolumeId": "vol-1", "Encrypted": False}]},
                {"VolumeIds": ["vol-1"]})

    # RDS: a private, encrypted staging database
    aws.respond("rds", "describe_db_instances", {"DBInstances": [{
        "DBInstanceIdentifier": "orders-db", "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT}:db:orders-db",
        "PubliclyAccessible": False, "StorageEncrypted": True,
        "TagList": [{"Key": "Environment", "Value": "staging"}],
    }]})

    # Lambda: an untagged function with a public URL
    fn_arn = f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:webhook"
    aws.respond("lambda", "list_functions", {"Functions": [{"FunctionName": "webhook", "FunctionArn": fn_arn}]})
    aws.respond("lambda", "get_function_url_config", {
        "FunctionUrl": "https://abcdefghij1234567890.lambda-url.us-east-1.on.aws/", "FunctionArn": fn_arn, "AuthType": "NONE",
        "CreationTime": "2026-01-01T00:00:00Z", "LastModifiedTime": "2026-01-01T00:00:00Z",
    }, {"FunctionName": "webhook"})
    aws.respond("lambda", "list_tags", {"Tags": {}}, {"Resource": fn_arn})


class AwsScannerTests(SimpleTestCase):
    """US-03: reading a real AWS account (with simulated responses)."""

    def test_scan_reads_every_resource_type(self):
        aws = FakeAws()
        stub_full_account(aws)
        found = {r.name: r for r in AwsScanner(client_factory=aws.factory).scan()}
        aws.assert_all_used()

        self.assertEqual(set(found), {"exports", "build-box", "orders-db", "webhook"})  # terminated skipped

        bucket = found["exports"]
        self.assertEqual((bucket.resource_type, bucket.environment), ("S3", "production"))
        self.assertTrue(bucket.is_public)
        self.assertFalse(bucket.is_encrypted)
        self.assertTrue(bucket.has_sensitive_data)
        self.assertEqual(bucket.cloud_id, "arn:aws:s3:::exports")

        instance = found["build-box"]
        self.assertEqual(instance.environment, "development")
        self.assertTrue(instance.is_public)
        self.assertFalse(instance.is_encrypted)
        self.assertEqual(instance.cloud_id, f"arn:aws:ec2:us-east-1:{ACCOUNT}:instance/i-001")

        db = found["orders-db"]
        self.assertEqual(db.environment, "staging")
        self.assertFalse(db.is_public)
        self.assertTrue(db.is_encrypted)

        function = found["webhook"]
        self.assertTrue(function.is_public)
        self.assertEqual(function.environment, "production")  # untagged is treated as production

    def test_bucket_with_block_public_access_is_private(self):
        aws = FakeAws()
        s3 = AwsScanner(client_factory=aws.factory)
        aws.respond("s3", "get_public_access_block", {"PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        }}, {"Bucket": "locked"})
        self.assertFalse(s3._bucket_is_public(aws.clients["s3"], "locked"))
        aws.assert_all_used()

    def test_bucket_public_through_acl(self):
        aws = FakeAws()
        s3 = AwsScanner(client_factory=aws.factory)
        aws.fail("s3", "get_public_access_block", "NoSuchPublicAccessBlockConfiguration", {"Bucket": "old"})
        aws.fail("s3", "get_bucket_policy_status", "NoSuchBucketPolicy", {"Bucket": "old"})
        aws.respond("s3", "get_bucket_acl", {"Grants": [
            {"Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
             "Permission": "READ"},
        ]}, {"Bucket": "old"})
        self.assertTrue(s3._bucket_is_public(aws.clients["s3"], "old"))

    def test_access_denied_gives_helpful_message(self):
        aws = FakeAws()
        aws.fail("sts", "get_caller_identity", "AccessDenied")
        with self.assertRaisesMessage(ScanError, "SecurityAudit"):
            AwsScanner(client_factory=aws.factory).scan()

    def test_invalid_credentials_give_helpful_message(self):
        aws = FakeAws()
        aws.fail("sts", "get_caller_identity", "InvalidClientTokenId")
        with self.assertRaisesMessage(ScanError, "invalid or expired"):
            AwsScanner(client_factory=aws.factory).scan()

    def test_missing_credentials_give_helpful_message(self):
        scanner = AwsScanner(client_factory=lambda service: mock.Mock(
            get_caller_identity=mock.Mock(side_effect=NoCredentialsError())
        ))
        with self.assertRaisesMessage(ScanError, "No AWS credentials"):
            scanner.scan()

    def test_unreadable_aws_response_gives_helpful_message(self):
        """For example, a network proxy returning a web page instead of AWS data."""
        from botocore.parsers import ResponseParserError

        scanner = AwsScanner(client_factory=lambda service: mock.Mock(
            get_caller_identity=mock.Mock(side_effect=ResponseParserError("invalid XML"))
        ))
        with self.assertRaisesMessage(ScanError, "Unexpected error while scanning AWS"):
            scanner.scan()

    def test_tag_rules(self):
        self.assertEqual(environment_from_tags({"Environment": "Prod"}), "production")
        self.assertEqual(environment_from_tags({"Environment": "test"}), "development")
        self.assertEqual(environment_from_tags({}), "production")
        self.assertTrue(sensitive_from_tags({"DataClassification": "PII"}))
        self.assertFalse(sensitive_from_tags({"DataClassification": "Public"}))

    def test_unknown_mode_is_rejected(self):
        with self.assertRaises(ScanError):
            get_scanner("azure")


class ScanAPITests(APITestCase):
    """US-03: running scans and their effect on CloudGuard data."""

    def setUp(self):
        self.admin = User.objects.create_user(username="admin-user", password="Str0ng-Test-Pass!")
        self.admin.groups.add(Group.objects.get(name=ADMIN))
        self.analyst = User.objects.create_user(username="analyst", password="Str0ng-Test-Pass!")
        self.analyst.groups.add(Group.objects.get(name=ANALYST))
        self.url = reverse("scan-list")

    def start_scan(self, user=None, **data):
        self.client.force_authenticate(user or self.admin)
        return self.client.post(self.url, data or {"mode": "demo"}, format="json")

    def test_demo_scan_adds_resources_with_risk_scores(self):
        response = self.start_scan()
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(response.data["status"], "completed")
        self.assertEqual(response.data["resources_found"], 6)
        self.assertEqual(response.data["resources_created"], 6)
        self.assertEqual(response.data["started_by"], "admin-user")
        bucket = CloudResource.objects.get(name="acme-customer-exports")
        self.assertEqual(bucket.risk_level, "Critical")
        self.assertIsNotNone(bucket.last_scanned_at)
        self.assertEqual(response.data["critical_found"],
                         CloudResource.objects.filter(risk_level="Critical").count())

    def test_rescanning_updates_instead_of_duplicating(self):
        self.start_scan()
        response = self.start_scan()
        self.assertEqual(response.data["resources_created"], 0)
        self.assertEqual(response.data["resources_updated"], 6)
        self.assertEqual(CloudResource.objects.count(), 6)

    def test_scan_keeps_manual_sensitive_flag(self):
        self.start_scan()
        server = CloudResource.objects.get(name="web-server-prod")
        server.has_sensitive_data = True
        server.save()
        self.start_scan()
        server.refresh_from_db()
        self.assertTrue(server.has_sensitive_data)

    def test_scan_does_not_touch_manual_resources(self):
        manual = CloudResource.objects.create(name="on-prem", resource_type="OTHER", environment="production")
        self.start_scan()
        manual.refresh_from_db()
        self.assertIsNone(manual.cloud_id)
        self.assertIsNone(manual.last_scanned_at)

    def test_scan_changes_appear_in_audit_trail(self):
        self.start_scan()
        entries = AuditLog.objects.filter(action="create", object_type="cloudresource")
        self.assertEqual(entries.count(), 6)
        self.assertEqual(entries.first().actor, self.admin)

    def test_analyst_cannot_start_scan(self):
        response = self.start_scan(user=self.analyst)
        self.assertEqual(response.status_code, status.HTTP_403_FORBIDDEN)
        self.assertEqual(ScanRun.objects.count(), 0)

    def test_analyst_can_view_scan_history(self):
        self.start_scan()
        self.client.force_authenticate(self.analyst)
        response = self.client.get(self.url)
        self.assertEqual(response.status_code, status.HTTP_200_OK)
        self.assertEqual(len(response.data), 1)

    @override_settings(CLOUDGUARD_SCAN_MODE="demo")
    def test_default_mode_comes_from_settings(self):
        self.client.force_authenticate(self.admin)
        response = self.client.post(self.url, {}, format="json")
        self.assertEqual(response.data["mode"], "demo")

    def test_failed_aws_scan_is_recorded_and_changes_nothing(self):
        with mock.patch("scanning.scanners.aws.AwsScanner.scan", side_effect=ScanError("No AWS credentials found.")):
            response = self.start_scan(mode="aws")
        self.assertEqual(response.status_code, status.HTTP_502_BAD_GATEWAY)
        self.assertEqual(response.data["status"], "failed")
        self.assertIn("No AWS credentials", response.data["error_message"])
        self.assertEqual(CloudResource.objects.count(), 0)

    def test_unexpected_error_is_recorded_not_crashed(self):
        with mock.patch("scanning.scanners.demo.DemoScanner.scan", side_effect=RuntimeError("boom")), \
                self.assertLogs("scanning.service", level="ERROR"):
            response = self.start_scan(mode="demo")
        self.assertEqual(response.status_code, status.HTTP_502_BAD_GATEWAY)
        self.assertEqual(response.data["status"], "failed")
        self.assertNotIn("boom", response.data["error_message"])  # internal details stay in the server log
        self.assertEqual(ScanRun.objects.get().status, "failed")

    def test_aws_scan_end_to_end(self):
        aws = FakeAws()
        stub_full_account(aws)
        real_init = AwsScanner.__init__

        def init_with_fake_aws(scanner, region=None, client_factory=None):
            real_init(scanner, region=region, client_factory=aws.factory)

        with mock.patch.object(AwsScanner, "__init__", init_with_fake_aws):
            response = self.start_scan(mode="aws", region="us-east-1")
        self.assertEqual(response.status_code, status.HTTP_201_CREATED)
        self.assertEqual(response.data["resources_created"], 4)
        self.assertEqual(CloudResource.objects.get(name="exports").risk_level, "Critical")

    def test_invalid_options_are_rejected(self):
        self.assertEqual(self.start_scan(mode="azure").status_code, status.HTTP_400_BAD_REQUEST)
        self.assertEqual(self.start_scan(mode="aws", region="moon-1").status_code, status.HTTP_400_BAD_REQUEST)

    def test_scanned_resources_cannot_have_cloud_id_changed(self):
        self.start_scan()
        bucket = CloudResource.objects.get(name="acme-customer-exports")
        self.client.patch(reverse("cloud-resource-detail", args=[bucket.id]), {"cloud_id": "hacked"}, format="json")
        bucket.refresh_from_db()
        self.assertEqual(bucket.cloud_id, "arn:aws:s3:::acme-customer-exports")
