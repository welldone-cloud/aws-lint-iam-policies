RUN_IN_REGION = "ALL"

SOURCE_SERVICE = "wafv2"


def analyze(account_id, region, boto_session, boto_config, policy_analysis_function):
    wafv2_client = boto_session.client(SOURCE_SERVICE, config=boto_config, region_name=region)

    # WAF for CloudFront is served by us-east-1
    scopes = ["REGIONAL"]
    if region == "us-east-1":
        scopes.append("CLOUDFRONT")

    # Iterate all rule groups
    for scope in scopes:
        call_params = {"Scope": scope}
        while True:
            list_rule_groups_response = wafv2_client.list_rule_groups(**call_params)
            for rule_group in list_rule_groups_response["RuleGroups"]:

                # Get the resource policy
                try:
                    get_permission_policy_response = wafv2_client.get_permission_policy(ResourceArn=rule_group["ARN"])
                except wafv2_client.exceptions.from_code("WAFNonexistentItemException"):
                    continue

                policy_analysis_function(
                    account_id=account_id,
                    region=region,
                    source_service=SOURCE_SERVICE,
                    resource_type="AWS::WAFv2::RuleGroup",
                    resource_name=rule_group["Name"],
                    resource_arn=rule_group["ARN"],
                    policy_document=get_permission_policy_response["Policy"],
                    access_analyzer_type="RESOURCE_POLICY",
                    disabled_finding_issue_codes=["MISSING_RESOURCE"],
                )

            try:
                call_params["NextMarker"] = list_rule_groups_response["NextMarker"]
            except KeyError:
                break
