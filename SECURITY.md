# Security Policy

## Acceptable use

This repository creates deliberately weak AWS resources and contains scripts that simulate attacks against them.

- Run it only in an AWS account you own, dedicated to this lab, with no real data.
- Do not point any script at accounts, hosts or resources you do not own.
- Follow the AWS Acceptable Use Policy and the AWS rules for security testing.

The scenario scripts refuse to run unless `LAB_ACCOUNT_ID` matches the current account.

## Reporting a problem

If you find a way for a scenario identity to escape its sandbox, or a secret committed by mistake, please report it privately through GitHub's "Report a vulnerability" button (Security tab) instead of a public issue.
