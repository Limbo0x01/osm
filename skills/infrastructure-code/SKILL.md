---
name: infrastructure-code
description: "Infrastructure as code review: Terraform, tfstate, CloudFormation, Helm charts, Dockerfile, compose, Ansible. Use when a repo holds *.tf, Chart.yaml or a Dockerfile: secrets in state, open ports, wide IAM rights, unpinned modules."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from security-agent-skills by Riyan Dhiman (MIT), see LICENSES"
---

# Infrastructure code

The files say what SHOULD run. Whether it runs so is a second question. Here you only read; for live systems see
cloud-misconfiguration, kubernetes and ci-cd.

Never run terraform init or plan on a stranger's folder: init downloads, and plan already runs code (data "external", providers).

Steps
1. Secrets: grep -rnEi '(password|secret|token|api_key|private_key)[a-z_]*"?[[:space:]]*[=:]' DIR
   also *.tfvars, *.tfstate, ENV and ARG in Dockerfiles, old commits. Found one: api-key-leaks.
   sensitive = true only hides the output: in the state it is plain text. List a state's names, not its values:
   jq -r '.resources[]|.type+"."+.name' terraform.tfstate
2. Rights: grep -rnE '"\*"|PassRole|AssumeRole|Principal' DIR
   Bad: Action * with Resource *; iam:PassRole on *; a role that another account may take without ExternalId; a GitHub
   OIDC trust without a condition on sub, or with repo:ORG/*.
3. Open to the world: grep -rnE '0\.0\.0\.0/0|::/0|publicly_accessible|public-read|block_public' DIR
   Bad on 22, 3389, 3306, 5432, 6379, 9200, 27017. S3: since April 2023 new buckets block public access, so acl =
   "public-read" alone opens nothing: read it together with the public access block, ownership controls and bucket policy.
4. State (the backend block): who may read it has every secret in it. Who may write it decides what the next apply does.
5. Who can start a run? A stranger's pull request that starts plan with cloud rights is code execution (ci-cd).
   provisioner "local-exec" runs at apply.
6. Modules: source without ?ref=, or on a branch; registry modules without version. .terraform.lock.hcl pins providers only.
7. CloudFormation: secret Parameters without NoEcho: true. NoEcho doesn't help if the value goes on to Outputs, Metadata or
   UserData.
8. Helm: on a chart you trust, helm template NAME DIR -f values.yaml and read the RESULT. Look for privileged, hostPath,
   hostNetwork, cluster-admin. A value without quote or toYaml can add keys, and tpl on a value runs it as a template: a bug
   only if somebody less trusted sets that value.
9. Dockerfile: an ARG or ENV secret stays in the image's history, also if a later line deletes it (docker history --no-trunc
   IMAGE). COPY . . without .dockerignore takes .git and .env along. Also: no USER, FROM without a digest, curl | sh.
   compose: /var/run/docker.sock mounted = root on the host. ports "6379:6379" listens on all addresses, and ufw doesn't stop it.

If the user has them (leads only): checkov -d DIR --compact --quiet ; trivy config DIR ; hadolint Dockerfile
trivy 0.69.4 was a hijacked release (CVE-2026-33634): don't use that one.

How sure is it
- Sure: a working secret, or a rule that opens a data store, in a module that is really used.
- Maybe: a default that every caller overrides. Follow the variable to its last value first.
- Not: folders examples/ and test/, 0.0.0.0/0 on 80 or 443 of a public site or for outgoing traffic, a website's bucket.

Proof
- file:line, who can reach it, and if it is in scope one read that shows it is live: the port answers, the bucket lists.

Do not report
- A list of scanner hits. Missing tags, logs or own KMS keys to a bounty program. FROM latest alone.
Fix: secret manager, least rights, own role and encryption for the state, pinned modules, no cloud rights for strangers' plans.

## Also: Ansible
- group_vars/ and host_vars/ for clear passwords and become_pass; files that begin with $ANSIBLE_VAULT and where their password is (vault_password_file in ansible.cfg, .vault_pass, CI variables).
- become with a shell or command task that uses a value somebody else sets = root on every host. no_log missing where a secret is used.
