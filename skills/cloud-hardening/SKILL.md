---
name: cloud-hardening
description: "Harden containers and a cloud account you own: Docker daemon and compose files, Kubernetes manifests, AWS settings. Use when asked to review or secure a docker-compose.yml, Dockerfile, pod spec, RBAC, S3, IAM or security groups."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# Hardening Docker, Kubernetes and AWS

The owner's side. Attacks: container-escape, kubernetes, cloud-misconfiguration. All this only reads; a change needs the user's yes.
osm's sandbox reaches neither Docker nor AWS: the user runs the commands and gives you the output.

Docker
1. docker ps -q | xargs -r docker inspect --format '{{.Name}} priv={{.HostConfig.Privileged}} user={{.Config.User}} add={{.HostConfig.CapAdd}} sec={{.HostConfig.SecurityOpt}} pid={{.HostConfig.PidMode}} net={{.HostConfig.NetworkMode}} binds={{.HostConfig.Binds}} ports={{json .HostConfig.PortBindings}}'
   As bad as root on the host: priv=true, docker.sock or / in binds, add with SYS_ADMIN or ALL. An empty user is root inside: medium.
2. Ports: an empty HostIp is every interface, and ufw doesn't stop it. Write "127.0.0.1:5432:5432".
3. ps -o args= -C dockerd   -H tcp://...:2375 gives the host to everybody who reaches it. Remove it, use ssh://.
4. Secrets: docker history --no-trunc IMAGE, and Env in docker inspect IMAGE. In builds: RUN --mount=type=secret.
5. Settings per container: cap_drop: [ALL], cap_add only what fails without, security_opt: [no-new-privileges:true], read_only: true with a
   tmpfs for /tmp, mem_limit, pids_limit; USER in the Dockerfile; images by digest.

Kubernetes
1. kubectl get pods -A -o json > pods.json, then:
   jq -r '.items[] | . as $p | .spec as $s | ($s.containers + ($s.initContainers // []))[] | .securityContext as $c
   | [(if $c.privileged then "privileged" else empty end), (if $s.hostPID or $s.hostIPC or $s.hostNetwork then "host namespace" else empty end),
      (if any($s.volumes[]?; .hostPath) then "hostPath" else empty end),
      (if (if $c.runAsNonRoot == null then $s.securityContext.runAsNonRoot else $c.runAsNonRoot end) != true then "may be root" else empty end)] as $f
   | select($f != []) | [$p.metadata.namespace, $p.metadata.name, .name, ($f | join(", "))] | @tsv' pods.json
   Network and storage pods in kube-system need this: list them apart.
2. Who is admin: kubectl get clusterrolebindings -o json | jq -r '.items[] | select(.roleRef.name=="cluster-admin") | .subjects[]? | [.kind,.namespace//"-",.name] | @tsv'
   Bad: an account named default, system:authenticated.
3. kubectl get ns -L pod-security.kubernetes.io/enforce   Empty = any pod may start. See first what would break:
   kubectl label --dry-run=server --overwrite ns NAME pod-security.kubernetes.io/enforce=baseline
4. kubectl get netpol -A   A namespace without one is open to all pods.
5. automountServiceAccountToken: false where the app doesn't use the API.

AWS (most are per region: repeat with --region)
1. aws iam get-account-summary   AccountMFAEnabled must be 1, AccountAccessKeysPresent 0. Users and keys: identity-review.
2. aws s3control get-public-access-block --account-id ID   four times true; an error NoSuchPublicAccessBlockConfiguration = not set.
   One bucket: aws s3api get-bucket-policy-status --bucket NAME   Ask who needs it before closing it.
3. aws ec2 describe-security-group-rules --output json | jq -r '.SecurityGroupRules[] | select((.IsEgress|not) and (.CidrIpv4=="0.0.0.0/0" or .CidrIpv6=="::/0")) | [.GroupId,.IpProtocol,.FromPort,.ToPort] | @tsv'
   Bad: 22, 3389, database ports, protocol -1 (all).
4. aws ec2 describe-instances --query 'Reservations[].Instances[].[InstanceId,MetadataOptions.HttpTokens]' --output text
   optional = an SSRF can take the role's keys. Wanted: required, if old programs can do it.
5. aws cloudtrail describe-trails   IsMultiRegionTrail true; get-trail-status --name ARN: IsLogging true.
6. aws rds describe-db-instances --query 'DBInstances[].[DBInstanceIdentifier,PubliclyAccessible,StorageEncrypted]' --output text

Result: a table: what, where, output line, why it matters, setting, what may break; worst first. AccessDenied = "not
checked", never "fine". A file in a repository is the plan, not what runs.

## Also: Azure and Google
- az storage account list --query "[].{n:name,public:allowBlobPublicAccess,tls:minimumTlsVersion,net:networkRuleSet.defaultAction,key:allowSharedKeyAccess}" -o table
- gcloud asset search-all-iam-policies --scope=organizations/ID --query="policy:allUsers OR policy:allAuthenticatedUsers"
- gcloud compute firewall-rules list: 0.0.0.0/0 to 22 or 3389. VMs that use PROJECT_NUMBER-compute@developer.gserviceaccount.com with wide scopes; keys of service
  accounts made by people; Cloud SQL with a public address; OS Login off; data access logs off. Rights come down from folder and organisation: look there too.
