#!/bin/bash

mkdir -p packages
pip install --target ./packages aws-lambda-powertools sshkey-tools
cd packages || exit 1
zip -r ../deployment_package.zip .
cd .. || exit 1
zip -g deployment_package.zip lambda_function.py