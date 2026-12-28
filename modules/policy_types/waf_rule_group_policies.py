RUN_IN_REGION = "us-east-1"

SOURCE_SERVICE = "waf"


def analyze(account_id, region, boto_session, boto_config, policy_analysis_function):
    waf_client = boto_session.client(SOURCE_SERVICE, config=boto_config, region_name=region)

    # Iterate all rule groups
    call_params = {}
    while True:
        list_rule_groups_response = waf_client.list_rule_groups(**call_params)
        for rule_group in list_rule_groups_response["RuleGroups"]:
            arn = "arn:aws:waf::{}:rulegroup/{}".format(account_id, rule_group["RuleGroupId"])

            # Get the resource policy
            try:
                get_permission_policy_response = waf_client.get_permission_policy(ResourceArn=arn)
            except waf_client.exceptions.from_code("WAFNonexistentItemException"):
                continue

            policy_analysis_function(
                account_id=account_id,
                region=region,
                source_service=SOURCE_SERVICE,
                resource_type="AWS::WAF::RuleGroup",
                resource_name=rule_group["Name"],
                resource_arn=arn,
                policy_document=get_permission_policy_response["Policy"],
                access_analyzer_type="RESOURCE_POLICY",
                disabled_finding_issue_codes=["MISSING_RESOURCE"],
            )

        try:
            call_params["NextMarker"] = list_rule_groups_response["NextMarker"]
        except KeyError:
            break
