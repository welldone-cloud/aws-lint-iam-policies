RUN_IN_REGION = "ALL"

SOURCE_SERVICE = "lambda-core"


def analyze(account_id, region, boto_session, boto_config, policy_analysis_function):
    lambda_core_client = boto_session.client(SOURCE_SERVICE, config=boto_config, region_name=region)
    lambda_client = boto_session.client("lambda", config=boto_config, region_name=region)

    # Iterate all Lambda runtimes
    lambda_runtimes_paginator = lambda_core_client.get_paginator("list_runtimes")
    try:
        for lambda_runtimes_page in lambda_runtimes_paginator.paginate():
            for lambda_runtime in lambda_runtimes_page["Items"]:

                # Fetch the policy of the runtime
                try:
                    get_policy_response = lambda_client.get_resource_policy(ResourceArn=lambda_runtime["Arn"])
                except lambda_client.exceptions.from_code("ResourceNotFoundException"):
                    # There is no policy configured
                    continue

                policy_analysis_function(
                    account_id=account_id,
                    region=region,
                    source_service=SOURCE_SERVICE,
                    resource_type="AWS::Lambda::Runtime",
                    resource_name=lambda_runtime["Name"],
                    resource_arn=lambda_runtime["Arn"],
                    policy_document=get_policy_response["Policy"],
                    access_analyzer_type="RESOURCE_POLICY",
                )

    # The service can also return AccessDenied exceptions when custom Lambda runtimes are not available in
    # a region. The error message allows to distinguish this from an actual lack of permissions.
    except (
        lambda_core_client.exceptions.from_code("AccessDeniedException"),
        lambda_core_client.exceptions.from_code("403"),
    ) as ex:
        if not "Unable to determine service/operation name" in ex.response["Error"].get("Message", ""):
            raise
