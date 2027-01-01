RUN_IN_REGION = "ALL"

SOURCE_SERVICE = "network-firewall"


def analyze(account_id, region, boto_session, boto_config, policy_analysis_function):
    network_firewall_client = boto_session.client(SOURCE_SERVICE, config=boto_config, region_name=region)
    firewall_paginator = network_firewall_client.get_paginator("list_firewalls")

    # Iterate all firewalls
    for firewall_page in firewall_paginator.paginate():
        for firewall in firewall_page["Firewalls"]:
            # Fetch the resource policy
            try:
                describe_resource_policy_response = network_firewall_client.describe_resource_policy(
                    ResourceArn=firewall["FirewallArn"]
                )
            except network_firewall_client.exceptions.from_code("ResourceNotFoundException"):
                # Skip if there is no resource policy configured
                continue

            policy_analysis_function(
                account_id=account_id,
                region=region,
                source_service=SOURCE_SERVICE,
                resource_type="AWS::NetworkFirewall::Firewall",
                resource_name=firewall["FirewallName"],
                resource_arn=firewall["FirewallArn"],
                policy_document=describe_resource_policy_response["Policy"],
                access_analyzer_type="RESOURCE_POLICY",
            )
