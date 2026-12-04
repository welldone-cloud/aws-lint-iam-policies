RUN_IN_REGION = "ALL"

SOURCE_SERVICE = "entityresolution"


def analyze(account_id, region, boto_session, boto_config, policy_analysis_function):
    entity_resolution_client = boto_session.client(SOURCE_SERVICE, config=boto_config, region_name=region)
    id_namespaces_paginator = entity_resolution_client.get_paginator("list_id_namespaces")

    # Iterate all ID namespaces
    for id_namespace_page in id_namespaces_paginator.paginate():
        for id_namespace in id_namespace_page["idNamespaceSummaries"]:

            # Fetch the resource policy
            try:
                get_policy_response = entity_resolution_client.get_policy(arn=id_namespace["idNamespaceArn"])
            except entity_resolution_client.exceptions.from_code("ResourceNotFoundException"):
                # There is no policy configured
                continue

            policy_analysis_function(
                account_id=account_id,
                region=region,
                source_service=SOURCE_SERVICE,
                resource_type="AWS::EntityResolution::IdNamespace",
                resource_name=id_namespace["idNamespaceName"],
                resource_arn=id_namespace["idNamespaceArn"],
                policy_document=get_policy_response["policy"],
                access_analyzer_type="RESOURCE_POLICY",
            )
