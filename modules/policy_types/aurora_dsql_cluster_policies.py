import json

RUN_IN_REGION = "ALL"

SOURCE_SERVICE = "dsql"


def analyze(account_id, region, boto_session, boto_config, policy_analysis_function):
    dsql_client = boto_session.client(SOURCE_SERVICE, config=boto_config, region_name=region)
    clusters_paginator = dsql_client.get_paginator("list_clusters")

    # Iterate all DSQL clusters
    try:
        for clusters_page in clusters_paginator.paginate():
            for cluster in clusters_page["clusters"]:
                # Get the resource-based policy
                try:
                    get_cluster_policy_response = dsql_client.get_cluster_policy(identifier=cluster["identifier"])
                except dsql_client.exceptions.from_code("ResourceNotFoundException"):
                    continue

                policy_analysis_function(
                    account_id=account_id,
                    region=region,
                    source_service=SOURCE_SERVICE,
                    resource_type="AWS::DSQL::Cluster",
                    resource_name=cluster["identifier"],
                    resource_arn=cluster["arn"],
                    policy_document=get_cluster_policy_response["policy"],
                    access_analyzer_type="RESOURCE_POLICY",
                )

    except dsql_client.exceptions.from_code("AccessDeniedException") as ex:
        # DSQL can return AccessDeniedException when the service is not available in a region. The error message
        # allows to distinguish from an actual lack of permissions.
        if "Caller is not allowlisted" not in ex.response["Error"].get("Message", ""):
            raise
