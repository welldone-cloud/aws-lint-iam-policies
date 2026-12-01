#!/usr/bin/env python3

import argparse
import boto3
import botocore.config
import botocore.exceptions
import enum
import importlib.metadata
import os
import packaging.requirements
import packaging.version
import pathlib
import re
import sys

from modules.account_analyzer import AccountAnalyzer
from modules.organization_analyzer import OrganizationAnalyzer
from modules.policy_analyzer import PolicyAnalyzer
from modules.result_collector import ResultCollector

AWS_DEFAULT_REGION = "us-east-1"

BOTO_CONFIG = botocore.config.Config(
    connect_timeout=5,
    read_timeout=5,
    retries={"total_max_attempts": 5, "mode": "standard"},
    user_agent_appid="aws-lint-iam-policies",
)

PATTERN_AWS_ACCOUNT_ID = re.compile(r"^\d{12}$")

PATTERN_AWS_ORGANIZATIONAL_UNIT = re.compile(r"^ou-[a-z0-9]{4,32}-[a-z0-9]{8,32}$")

PATTERN_AWS_REGION = re.compile(r"^([a-z]+-){2,}\d+$")

PATTERN_AWS_ROLE_NAME = re.compile(r"^(?:/?[\w+=,.@_-]+/)*[\w+=,.@-]{1,64}$")

PATTERN_FINDING_ISSUE_CODE = re.compile(r"^[A-Z0-9_]+$")

REQUIREMENTS_FILE = "requirements.txt"


class Scope(enum.Enum):
    ACCOUNT = enum.auto()
    ORGANIZATION = enum.auto()


def parse_scope(val):
    try:
        return Scope[val.upper()]
    except KeyError:
        raise argparse.ArgumentTypeError(
            "Invalid scope value: {}. Must be one of: {}".format(val, ", ".join(s.name for s in Scope))
        )


def parse_member_accounts_role(val):
    if not PATTERN_AWS_ROLE_NAME.fullmatch(val):
        raise argparse.ArgumentTypeError("Invalid IAM role name: {}".format(val))
    return val


def parse_policy_types(val):
    supported_policy_types = PolicyAnalyzer.get_supported_policy_types()
    for policy_type in val.split(","):
        if policy_type not in supported_policy_types:
            raise argparse.ArgumentTypeError("Unrecognized policy type name: {}".format(policy_type))
    return val.split(",")


def parse_regions(val):
    for region in val.split(","):
        if not PATTERN_AWS_REGION.fullmatch(region):
            raise argparse.ArgumentTypeError("Invalid region format: {}".format(region))
    return val.split(",")


def parse_organizations_accounts(val):
    for account in val.split(","):
        if not PATTERN_AWS_ACCOUNT_ID.fullmatch(account):
            raise argparse.ArgumentTypeError("Invalid account ID format: {}".format(account))
    return val.split(",")


def parse_trusted_accounts(val):
    for account in val.split(","):
        if account != "SAMEORG" and not PATTERN_AWS_ACCOUNT_ID.fullmatch(account):
            raise argparse.ArgumentTypeError("Invalid account ID format: {}".format(account))
    return val.split(",")


def parse_ous(val):
    for ou in val.split(","):
        if not PATTERN_AWS_ORGANIZATIONAL_UNIT.fullmatch(ou):
            raise argparse.ArgumentTypeError("Invalid OU ID format: {}".format(ou))
    return val.split(",")


def parse_issue_codes(val):
    for issue_code in val.split(","):
        if not PATTERN_FINDING_ISSUE_CODE.fullmatch(issue_code):
            raise argparse.ArgumentTypeError("Invalid issue code format: {}".format(issue_code))
    return val.split(",")


def validate_args(parser, args):
    if args.list_policy_types:
        denied_args = (
            ("scope", "--scope"),
            ("member_accounts_role", "--member-accounts-role"),
            ("profile", "--profile"),
            ("trusted_accounts", "--trusted-accounts"),
            ("exclude_policy_types", "--exclude-policy-types"),
            ("include_policy_types", "--include-policy-types"),
            ("exclude_regions", "--exclude-regions"),
            ("include_regions", "--include-regions"),
            ("exclude_accounts", "--exclude-accounts"),
            ("include_accounts", "--include-accounts"),
            ("exclude_ous", "--exclude-ous"),
            ("include_ous", "--include-ous"),
            ("exclude_finding_issue_codes", "--exclude-finding-issue-codes"),
            ("include_finding_issue_codes", "--include-finding-issue-codes"),
        )
        for var_name, arg_name in denied_args:
            if getattr(args, var_name):
                parser.error("argument {}: not allowed when listing policy types".format(arg_name))

    elif args.scope == Scope.ACCOUNT:
        denied_args = (
            ("member_accounts_role", "--member-accounts-role"),
            ("exclude_accounts", "--exclude-accounts"),
            ("include_accounts", "--include-accounts"),
            ("exclude_ous", "--exclude-ous"),
            ("include_ous", "--include-ous"),
        )
        for var_name, arg_name in denied_args:
            if getattr(args, var_name):
                parser.error("argument {}: not allowed when using scope {}".format(arg_name, Scope.ACCOUNT.name))

        if "SAMEORG" in args.trusted_accounts:
            parser.error(
                "argument --trusted-accounts: SAMEORG only supported when using scope {}".format(
                    Scope.ORGANIZATION.name
                )
            )

    elif args.scope == Scope.ORGANIZATION:
        required_args = (("member_accounts_role", "--member-accounts-role"),)
        for var_name, arg_name in required_args:
            if not getattr(args, var_name):
                parser.error("argument {}: required when using scope {}".format(arg_name, Scope.ORGANIZATION.name))


if __name__ == "__main__":
    # Check runtime environment
    if sys.version_info < (3, 11):
        print("Python version 3.11 or higher required")
        sys.exit(1)
    with open(os.path.join(pathlib.Path(__file__).parent, REQUIREMENTS_FILE), "r") as requirements_file:
        for requirements_line in requirements_file.read().splitlines():
            requirement = packaging.requirements.Requirement(requirements_line)
            expected_version_specifier = requirement.specifier
            try:
                installed_version = packaging.version.parse(importlib.metadata.version(requirement.name))
                if installed_version not in expected_version_specifier:
                    raise ImportError()
            except:
                print("Unfulfilled requirement: {}".format(requirements_line))
                sys.exit(1)

    # Parse arguments
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("-h", "--help", action="help", help="Show this help message and exit.")
    mutually_exclusive_args = parser.add_mutually_exclusive_group(required=True)
    mutually_exclusive_args.add_argument(
        "--list-policy-types",
        action="store_true",
        help="List all supported policy types and exit.",
    )
    mutually_exclusive_args.add_argument(
        "--scope",
        type=parse_scope,
        help="Use either 'ACCOUNT' to target a single account or 'ORGANIZATION' to target multiple accounts of an Organization.",
    )
    parser.add_argument(
        "--member-accounts-role",
        type=parse_member_accounts_role,
        help="Assume the specified IAM role name in member accounts of the Organization.",
    )
    parser.add_argument(
        "--profile",
        help="Use the specified AWS named profile.",
    )
    parser.add_argument(
        "--trusted-accounts",
        default=[],
        type=parse_trusted_accounts,
        help="Treat the specified comma-separated list of account IDs as trusted and do not generate trusted outside principal findings for them. Use 'SAMEORG' to refer to all accounts that belong to the Organization.",
    )
    parser.add_argument(
        "--exclude-policy-types",
        default=[],
        type=parse_policy_types,
        help="Do not target the specified comma-separated list of policy types.",
    )
    parser.add_argument(
        "--include-policy-types",
        default=[],
        type=parse_policy_types,
        help="Only target the specified comma-separated list of policy types.",
    )
    parser.add_argument(
        "--exclude-regions",
        default=[],
        type=parse_regions,
        help="Do not target the specified comma-separated list of regions.",
    )
    parser.add_argument(
        "--include-regions",
        default=[],
        type=parse_regions,
        help="Only target the specified comma-separated list of regions.",
    )
    parser.add_argument(
        "--exclude-accounts",
        default=[],
        type=parse_organizations_accounts,
        help="Do not target the specified comma-separated list of account IDs.",
    )
    parser.add_argument(
        "--include-accounts",
        default=[],
        type=parse_organizations_accounts,
        help="Only target the specified comma-separated list of account IDs.",
    )
    parser.add_argument(
        "--exclude-ous",
        default=[],
        type=parse_ous,
        help="Do not target the specified comma-separated list of OU IDs of the Organization.",
    )
    parser.add_argument(
        "--include-ous",
        default=[],
        type=parse_ous,
        help="Only target the specified comma-separated list of OU IDs of the Organization.",
    )
    parser.add_argument(
        "--exclude-finding-issue-codes",
        default=[],
        type=parse_issue_codes,
        help="Do not report the specified comma-separated list of finding issue codes.",
    )
    parser.add_argument(
        "--include-finding-issue-codes",
        default=[],
        type=parse_issue_codes,
        help="Only report the specified comma-separated list of finding issue codes.",
    )
    args = parser.parse_args()
    validate_args(parser, args)

    # Handle case of listing policy types
    if args.list_policy_types:
        for policy_type in PolicyAnalyzer.get_supported_policy_types():
            print(policy_type)
        sys.exit(0)

    # Use the default region configured by the user and use a fallback value if none is set
    try:
        boto_session = boto3.Session(profile_name=args.profile)
        if not boto_session.region_name:
            boto_session = boto3.Session(profile_name=args.profile, region_name=AWS_DEFAULT_REGION)
    except botocore.exceptions.ProfileNotFound as ex:
        print("Error: {}".format(ex))
        sys.exit(1)

    # Validate provided credentials
    try:
        sts_client = boto_session.client("sts", config=BOTO_CONFIG)
        get_caller_identity_response = sts_client.get_caller_identity()
    except (
        botocore.exceptions.LoginTokenLoadError,
        botocore.exceptions.NoCredentialsError,
        botocore.exceptions.PartialCredentialsError,
        botocore.exceptions.CredentialRetrievalError,
        botocore.exceptions.UnknownCredentialError,
        botocore.exceptions.ClientError,
        botocore.exceptions.LoginRefreshRequired,
    ) as ex:
        if isinstance(ex, botocore.exceptions.ClientError) and ex.response["Error"].get("Code") not in (
            "InvalidClientTokenId",
            "InvalidIdentityToken",
            "ExpiredToken",
            "SignatureDoesNotMatch",
        ):
            raise
        print("No or invalid AWS credentials configured for partition 'aws'")
        sys.exit(1)

    # Get account details and validate partition
    account_id = get_caller_identity_response["Account"]
    principal = get_caller_identity_response["Arn"]
    partition = principal.split(":")[1]
    if partition != "aws":
        print("Invalid AWS partition '{}': only 'aws' is supported".format(partition))
        sys.exit(1)

    # Validate regions provided as arguments
    provided_regions = set(args.exclude_regions + args.include_regions)
    if provided_regions:
        ec2_client = boto_session.client("ec2", config=BOTO_CONFIG)
        try:
            describe_regions_response = ec2_client.describe_regions(AllRegions=True)
        except botocore.exceptions.ClientError:
            print("Cannot read available AWS regions")
            sys.exit(1)
        available_regions = {region["RegionName"] for region in describe_regions_response["Regions"]}
        for region in provided_regions:
            if region not in available_regions:
                print("Unrecognized region: {}".format(region))
                sys.exit(1)

    # Handle ACCOUNT scope
    if args.scope == Scope.ACCOUNT:
        result_collector = ResultCollector(
            account_id,
            principal,
            args.scope,
            args.exclude_finding_issue_codes,
            args.include_finding_issue_codes,
        )
        account_analyzer = AccountAnalyzer(
            account_id,
            boto_session,
            BOTO_CONFIG,
            result_collector,
            args.trusted_accounts,
            args.exclude_policy_types,
            args.include_policy_types,
            args.exclude_regions,
            args.include_regions,
        )
        account_analyzer.analyze_account()
        result_collector.write_result_files()

    # Handle ORGANIZATION scope
    elif args.scope == Scope.ORGANIZATION:
        organizations_client = boto_session.client("organizations", config=BOTO_CONFIG)
        try:
            # Confirm we are running with credentials of the management account
            try:
                describe_organization_response = organizations_client.describe_organization()
            except organizations_client.exceptions.AWSOrganizationsNotInUseException:
                print("AWS Organizations is not configured for this account")
                sys.exit(1)
            if account_id != describe_organization_response["Organization"]["MasterAccountId"]:
                print(
                    "Need to run with credentials of the Organizations management account when using scope {}".format(
                        Scope.ORGANIZATION.name
                    )
                )
                sys.exit(1)

            # Validate accounts provided as arguments
            provided_accounts = set(args.exclude_accounts + args.include_accounts)
            for account in provided_accounts:
                try:
                    organizations_client.describe_account(AccountId=account)
                except organizations_client.exceptions.AccountNotFoundException:
                    print("Unrecognized account in Organization: {}".format(account))
                    sys.exit(1)

            # Validate OUs provided as arguments
            provided_ous = set(args.exclude_ous + args.include_ous)
            for ou in provided_ous:
                try:
                    organizations_client.describe_organizational_unit(OrganizationalUnitId=ou)
                except organizations_client.exceptions.OrganizationalUnitNotFoundException:
                    print("Unrecognized OU in Organization: {}".format(ou))
                    sys.exit(1)

            # Populate trusted accounts when using SAMEORG
            if "SAMEORG" in args.trusted_accounts:
                organizations_accounts = []
                accounts_paginator = organizations_client.get_paginator("list_accounts")
                for accounts_page in accounts_paginator.paginate():
                    organizations_accounts.extend(account["Id"] for account in accounts_page["Accounts"])
                args.trusted_accounts = set(args.trusted_accounts + organizations_accounts) - set(["SAMEORG"])

            result_collector = ResultCollector(
                account_id,
                principal,
                args.scope,
                args.exclude_finding_issue_codes,
                args.include_finding_issue_codes,
            )
            organization_analyzer = OrganizationAnalyzer(
                describe_organization_response,
                args.member_accounts_role,
                AWS_DEFAULT_REGION,
                boto_session,
                BOTO_CONFIG,
                result_collector,
                args.trusted_accounts,
                args.exclude_policy_types,
                args.include_policy_types,
                args.exclude_regions,
                args.include_regions,
                args.exclude_accounts,
                args.include_accounts,
                args.exclude_ous,
                args.include_ous,
            )
            organization_analyzer.analyze_organization()
            result_collector.write_result_files()

        except organizations_client.exceptions.AccessDeniedException:
            print("Insufficient permissions to communicate with the AWS Organizations service")
            sys.exit(1)

    print("Done. See results directory.")
