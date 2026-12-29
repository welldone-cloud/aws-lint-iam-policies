# aws-lint-iam-policies

Runs IAM policy linting and security checks against either a single AWS account or multiple member accounts of an AWS Organization. Stores all supported identity-based and resource-based policies to a local directory and reports on those that may violate security best practices or contain errors. Results are written in JSON ([see example](doc/example_results.json)), CSV ([see example](doc/example_results.csv)) and HTML format (<a href="https://github.com/welldone-cloud/aws-lint-iam-policies/raw/refs/heads/main/doc/example_results.html.zip" download>see example</a>).

Internally, the script makes use of three mechanisms to gather its results:

1. AWS IAM Access Analyzer policy validation, which is mostly known for showing recommendations when manually editing IAM policies on the AWS Console UI. These checks are created and maintained by AWS and are closer described [here](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html).
![](./doc/access_analyzer_console.png)

2. AWS IAM Access Analyzer checks for public access, which test whether resource-based policies grant unrestricted public access (e.g., to S3 buckets, SQS queues, etc.). This is closer described [here](https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_CheckNoPublicAccess.html).

3. Custom policy checks that, for example, report on trust relationships to other AWS accounts and to identity providers.



## Usage

Make sure you have AWS credentials configured for your target environment. This can be done by using [environment 
variables](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-envvars.html), or by using [aws login](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sign-in.html), or by specifying a [named 
profile](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-files.html) in the optional `--profile` 
argument.

* If your are running the script against a single AWS account, you require at least [these permissions](resources/permissions_scope_account.json). 

* If you are running the script against multiple member accounts of an AWS Organization, you must use credentials that belong to the Organizations management account and have at least [these permissions](resources/permissions_scope_organization.json). The member accounts need to have an IAM role configured that can be assumed from the Organizations management account (and which you specify in the `--member-accounts-role` argument). In many cases, there is the default `OrganizationAccountAccessRole` available. When the script assumes the role specified, it automatically drops its permissions to read-only and [these permissions](resources/permissions_scope_account.json), via session policies. 

Ensure you run at least Python 3.11 (or newer) and install dependencies:

```bash
pip install -r requirements.txt
```

### Example invocations

Running the script against a single AWS account, targeting all regions and all supported policy types:
```bash
python aws_lint_iam_policies.py --scope ACCOUNT
```

Running the script against a single AWS account, targeting only two specific regions and checking only S3 bucket policies and KMS key policies:
```bash
python aws_lint_iam_policies.py \
  --scope ACCOUNT \
  --include-regions us-east-1,eu-central-1 \
  --include-policy-types s3_bucket_policies,kms_key_policies
```

Running the script against all accounts of an AWS Organizations OU, excluding one account of that OU:
```bash
python aws_lint_iam_policies.py \
  --scope ORGANIZATION \
  --member-accounts-role OrganizationAccountAccessRole \
  --include-ous ou-abcd-a1b2c3d4 \
  --exclude-accounts 112233445566
```

Running the script against all accounts of an AWS Organizations OU, not reporting cross-account trusts to other accounts of the same Organization and to a specific external account:
```bash
python aws_lint_iam_policies.py \
  --scope ORGANIZATION \
  --member-accounts-role OrganizationAccountAccessRole \
  --include-ous ou-abcd-a1b2c3d4 \
  --trusted-accounts SAMEORG,998877665544
```



## Supported arguments

```
--list-policy-types
    List all supported policy types and exit.
--scope SCOPE
    Use either 'ACCOUNT' to target a single account or 'ORGANIZATION' to target multiple accounts of an Organization.
--member-accounts-role MEMBER_ACCOUNTS_ROLE
    Assume the specified IAM role name in member accounts of the Organization.
--profile PROFILE
    Use the specified AWS named profile.
--trusted-accounts TRUSTED_ACCOUNTS
    Treat the specified comma-separated list of account IDs as trusted and do not generate trusted outside principal findings for them. Use 'SAMEORG' to refer to all accounts that belong to the Organization.
--exclude-policy-types EXCLUDE_POLICY_TYPES
    Do not target the specified comma-separated list of policy types.
--include-policy-types INCLUDE_POLICY_TYPES
    Only target the specified comma-separated list of policy types.
--exclude-regions EXCLUDE_REGIONS
    Do not target the specified comma-separated list of regions.
--include-regions INCLUDE_REGIONS
    Only target the specified comma-separated list of regions.
--exclude-accounts EXCLUDE_ACCOUNTS
    Do not target the specified comma-separated list of account IDs.
--include-accounts INCLUDE_ACCOUNTS
    Only target the specified comma-separated list of account IDs.
--exclude-ous EXCLUDE_OUS
    Do not target the specified comma-separated list of OU IDs of the Organization.
--include-ous INCLUDE_OUS
    Only target the specified comma-separated list of OU IDs of the Organization.
--exclude-finding-issue-codes EXCLUDE_FINDING_ISSUE_CODES
    Do not report the specified comma-separated list of finding issue codes.
--include-finding-issue-codes INCLUDE_FINDING_ISSUE_CODES
    Only report the specified comma-separated list of finding issue codes.
```



## Supported policy types

The following IAM policy types are analyzed:

* ACM private CA policies
* AMS Prometheus workspace policies
* API Gateway custom domain name policies
* API Gateway custom domain name private domain policies
* API Gateway REST API policies
* App Mesh mesh policies
* AppSync GraphQL API policies
* ARC cluster policies
* ARC region switch plan policies
* Aurora DSQL cluster policies
* Backup vault policies
* BCM dashboard policies
* Bedrock custom model policies
* Bedrock guardrail policies
* Bedrock guardrail profile policies
* Bedrock knowledge base policies
* Billing view policies
* Cloud Map namespace policies
* Cloud WAN core network policies
* CloudFront VPC origin policies
* CloudHSM backup policies
* CloudTrail channel policies
* CloudTrail dashboard policies
* CloudTrail event data store policies
* CloudWatch Logs delivery destination policies
* CloudWatch Logs destination policies
* CloudWatch Logs resource policies
* CloudWatch OAM sink policies
* CloudWatch RUM app monitor policies
* CodeArtifact domain policies
* CodeArtifact repository policies
* CodeBuild build project policies
* CodeBuild report group policies
* CodeConnections connection policies
* DataZone domain policies
* DynamoDB stream policies
* DynamoDB table policies
* EBS volume policies
* EC2 capacity reservation policies
* EC2 CoIP pool policies
* EC2 dedicated host policies
* EC2 Image Builder component policies
* EC2 Image Builder container recipe policies
* EC2 Image Builder image policies
* EC2 Image Builder image recipe policies
* EC2 placement group policies
* ECR private registry policies
* ECR private repository policies
* ECR public repository policies
* EFS file system policies
* ELB trust store policies
* Elemental MediaStore container policies
* End User Messaging opt-out list policies
* End User Messaging phone number policies
* End User Messaging pool policies
* End User Messaging sender ID policies
* Entity Resolution id mapping workflow policies
* Entity Resolution id namespace policies
* Entity Resolution matching workflow policies
* EventBridge event bus policies
* EventBridge schema registry policies
* FSx volume policies
* Glacier vault access policies
* Glacier vault lock policies
* Glue data catalog policies
* Glue database policies
* Glue table policies
* IAM group inline policies
* IAM Identity Center application policies
* IAM Identity Center permission set inline policies
* IAM managed policies
* IAM role inline policies
* IAM role trust policies
* IAM user inline policies
* IoT core policies
* Kinesis data stream consumer policies
* Kinesis data stream policies
* KMS key policies
* Lambda function alias policies
* Lambda function policies
* Lambda layer policies
* Lambda runtime policies
* Lambda web function policies
* Lex bot alias policies
* Lex bot policies
* License Manager license configuration policies
* Marketplace Catalog entity policies
* Migration Hub Refactor Spaces environment policies
* MSK cluster policies
* Multi-party approval team policies
* Network Firewall firewall policies
* Network Firewall policy policies
* Network Firewall rule group policies
* ODB cloud exadata infrastructure policies
* ODB Exascale DB storage vault policies
* ODB network policies
* OpenSearch domain policies
* Organizations delegation policies
* Organizations resource control policies
* Organizations service control policies
* Outposts local gateway route table policies
* Outposts outpost policies
* Outposts site policies
* Payment Cryptography key policies
* RDS Aurora cluster policies
* Redshift serverless snapshot policies
* Redshift serverless workgroup policies
* Rekognition custom labels project policies
* Resource Explorer view policies
* Resource Groups group policies
* Route53 Global Resolver DNS view policies
* Route53 Profiles profile policies
* Route53 Resolver firewall rule group policies
* Route53 Resolver resolver query log config policies
* Route53 Resolver resolver rule policies
* S3 access grants instance policies
* S3 access point policies
* S3 bucket policies
* S3 directory bucket access point policies
* S3 directory bucket policies
* S3 file system policies
* S3 multi-region access point policies
* S3 object Lambda access point policies
* S3 on Outposts access point policies
* S3 on Outposts bucket policies
* S3 table bucket policies
* S3 table policies
* S3 vector bucket policies
* SageMaker feature group catalog policies
* SageMaker feature group policies
* SageMaker hub policies
* SageMaker lineage group policies
* SageMaker model card policies
* SageMaker model package group policies
* SageMaker partner app policies
* SageMaker pipeline policies
* SageMaker training plan policies
* Secrets manager secret policies
* Security Hub product subscription policies
* Service Catalog AppRegistry application policies
* Service Catalog AppRegistry attribute group policies
* SES identity authorization policies
* Sign-In policies
* SNS topic policies
* SQS queue policies
* SSM document policies
* SSM Incident Manager contact policies
* SSM Incident Manager response plan policies
* SSM OpsCenter OpsItemGroup policies
* SSM Parameter Store parameter policies
* Verified Access group policies
* VPC endpoint policies
* VPC IPAM pool policies
* VPC IPAM resource discovery policies
* VPC Lattice resource configuration policies
* VPC Lattice service auth policies
* VPC Lattice service network auth policies
* VPC Lattice service network policies
* VPC Lattice service policies
* VPC prefix list policies
* VPC security group policies
* VPC subnet policies
* VPC Traffic Mirroring target policies
* VPC Transit Gateway multicast domain policies
* VPC Transit Gateway policies
* WAF regional rule group policies
* WAF rule group policies
* WAFv2 rule group policies
* X-Ray policies



## Notes

* The script currently supports only the AWS commercial partition (`aws`).

* The provided minimum IAM permissions exceed the policy size limit for IAM user inline policies (2048 characters). Use managed policies or roles instead, which have higher policy size limits.

* The script lints policies that are using the AWS IAM policy language. It is not capable of linting other policy types, such as Cedar policies (as used in AWS Verified Access and AWS Verified Permissions) or declarative policies.
