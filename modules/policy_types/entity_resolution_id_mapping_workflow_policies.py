RUN_IN_REGION = "ALL"

SOURCE_SERVICE = "entityresolution"


def analyze(account_id, region, boto_session, boto_config, policy_analysis_function):
    entity_resolution_client = boto_session.client(SOURCE_SERVICE, config=boto_config, region_name=region)
    id_mapping_workflows_paginator = entity_resolution_client.get_paginator("list_id_mapping_workflows")

    # Iterate all ID mapping workflows
    for id_mapping_workflow_page in id_mapping_workflows_paginator.paginate():
        for id_mapping_workflow in id_mapping_workflow_page["workflowSummaries"]:

            # Fetch the resource policy
            try:
                get_policy_response = entity_resolution_client.get_policy(arn=id_mapping_workflow["workflowArn"])
            except entity_resolution_client.exceptions.from_code("ResourceNotFoundException"):
                # There is no policy configured
                continue

            policy_analysis_function(
                account_id=account_id,
                region=region,
                source_service=SOURCE_SERVICE,
                resource_type="AWS::EntityResolution::IdMappingWorkflow",
                resource_name=id_mapping_workflow["workflowName"],
                resource_arn=id_mapping_workflow["workflowArn"],
                policy_document=get_policy_response["policy"],
                access_analyzer_type="RESOURCE_POLICY",
            )
