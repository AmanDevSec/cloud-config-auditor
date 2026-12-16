# Cloud Security Configuration Auditor

Review a simplified cloud configuration for missing MFA, public storage, encryption settings and unrestricted administrative ingress. Generates prioritized findings and remediation guidance.

## Run locally

Requires Python 3.10 or newer; no third-party dependencies. From this repository directory:

```sh
python audit.py sample.json
python -m unittest discover -v
```

## Scope and limitations

The schema is fictional and provider-neutral, not an AWS/Azure API export. This offline demonstration does not connect to cloud accounts, cover all misconfigurations or certify compliance.

## Learning notes

This is an AI-assisted educational starter project. Sample data is fictional. Review the source code, run the tests, and document your own improvements and observations before presenting it as portfolio work.
