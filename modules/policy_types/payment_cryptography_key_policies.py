RUN_IN_REGION = "ALL"

SOURCE_SERVICE = "payment-cryptography"


def analyze(account_id, region, boto_session, boto_config, policy_analysis_function):
    payment_cryptography_client = boto_session.client(SOURCE_SERVICE, config=boto_config, region_name=region)
    list_keys_paginator = payment_cryptography_client.get_paginator("list_keys")

    # Iterate all Payment Cryptography keys
    for keys_page in list_keys_paginator.paginate(KeyState="CREATE_COMPLETE"):
        for key in keys_page["Keys"]:

            # Key policies are not supported for replicated keys
            if key.get("MultiRegionKeyType") == "REPLICA":
                continue

            # Fetch the key policy
            get_resource_policy_response = payment_cryptography_client.get_resource_policy(ResourceArn=key["KeyArn"])
            if not get_resource_policy_response["Policy"]:
                continue

            policy_analysis_function(
                account_id=account_id,
                region=region,
                source_service=SOURCE_SERVICE,
                resource_type="AWS::PaymentCryptography::Key",
                resource_name=key["KeyArn"].split("/")[-1],
                resource_arn=key["KeyArn"],
                policy_document=get_resource_policy_response["Policy"],
                access_analyzer_type="RESOURCE_POLICY",
            )
