import os
from datetime import datetime, timedelta, timezone

import boto3
from aws_lambda_powertools.utilities.data_classes import (
    APIGatewayProxyEventV2,
    event_source,
)
from aws_lambda_powertools.utilities.typing import LambdaContext
from sshkey_tools.cert import CertificateFields, SSHCertificate
from sshkey_tools.fields import (
    CertificateTypeField,
    CriticalOptionsField,
    ExtensionsField,
    KeyIdField,
    PrincipalsField,
    SerialField,
    ValidAfterField,
    ValidBeforeField,
)
from sshkey_tools.keys import PrivateKey, PublicKey


def sign_host_key(
    host_pub_key_str: str,
    ca_priv_key_str: str,
    hostnames: list[str],
    serial: int,
) -> str:
    subject_pubkey = PublicKey.from_string(host_pub_key_str)
    ca_privkey = PrivateKey.from_string(ca_priv_key_str)

    now = datetime.now(timezone.utc)
    fields = CertificateFields(
        serial=SerialField(serial),
        cert_type=CertificateTypeField(2),
        key_id=KeyIdField(hostnames[0]),
        principals=PrincipalsField(hostnames),
        valid_after=ValidAfterField(now),
        valid_before=ValidBeforeField(now + timedelta(days=90)),
        critical_options=CriticalOptionsField([]),
        extensions=ExtensionsField([]),
    )

    cert = SSHCertificate.create(
        subject_pubkey=subject_pubkey,
        ca_privkey=ca_privkey,
        fields=fields,
    )

    cert.sign()

    return cert.to_string()


@event_source(data_class=APIGatewayProxyEventV2)
def lambda_handler(event: APIGatewayProxyEventV2, context: LambdaContext):
    SERIAL_PARAMETER_NAME = os.getenv("SERIAL_PARAMETER_NAME")
    if SERIAL_PARAMETER_NAME is None:
        raise ValueError("SERIAL_PARAMETER_NAME environment variable is not set")

    CA_PRIVATE_KEY_SECRET_NAME = os.getenv("CA_PRIVATE_KEY_SECRET_NAME")
    if CA_PRIVATE_KEY_SECRET_NAME is None:
        raise ValueError("CA_PRIVATE_KEY_SECRET_NAME environment variable is not set")

    ALLOWED_HOSTNAMES = os.getenv("ALLOWED_HOSTNAMES")
    if ALLOWED_HOSTNAMES is None:
        raise ValueError("ALLOWED_HOSTNAMES environment variable is not set")

    body = event.json_body or {}

    if "host_public_key" not in body:
        return {
            "statusCode": 400,
            "body": '"host_public_key" is required in the request body',
        }

    if "hostnames" not in body:
        return {
            "statusCode": 400,
            "body": '"hostnames" is required in the request body',
        }

    hostnames = [
        hostname.strip()
        for hostname in body["hostnames"].split(",")
        if hostname.strip() != ""
    ]
    if len(hostnames) == 0:
        return {
            "statusCode": 400,
            "body": "At least one valid hostname must be provided",
        }

    for hostname in hostnames:
        if hostname not in ALLOWED_HOSTNAMES.split(","):
            return {"statusCode": 403, "body": f"Hostname {hostname} is not allowed"}

    client_ssm = boto3.client("ssm")
    response_serial = client_ssm.get_parameter(
        Name=SERIAL_PARAMETER_NAME,
    )

    if (
        response_serial["Parameter"] is None
        or "Value" not in response_serial["Parameter"]
    ):
        raise ValueError(f"SSM Parameter {SERIAL_PARAMETER_NAME} not found")

    serial = int(response_serial["Parameter"]["Value"])

    client_secrets = boto3.client("secretsmanager")
    response_secret = client_secrets.get_secret_value(
        SecretId=CA_PRIVATE_KEY_SECRET_NAME,
    )

    signed_cert_str = sign_host_key(
        host_pub_key_str=body["host_public_key"],
        ca_priv_key_str=response_secret["SecretString"],
        hostnames=hostnames,
        serial=serial,
    )

    client_ssm.put_parameter(
        Name=SERIAL_PARAMETER_NAME,
        Value=str(serial + 1),
        Type="String",
        Overwrite=True,
    )

    return {
        "statusCode": 200,
        "body": signed_cert_str,
    }
