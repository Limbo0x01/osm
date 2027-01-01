---
name: cloud-misconfiguration
description: "AWS, Azure and Google Cloud testing. Use when a target uses buckets, blobs, Cognito or Firebase, or you have a cloud key, a role's credentials or metadata access and need to know what they can reach."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from claude-red (MIT), see LICENSES"
---

# Cloud

Found credentials: one call that says whose they are, then stop and tell the user. Everything after it needs their leave
and an account in scope. Never write, create keys or roles, share snapshots or switch logs off on a real target.

Without credentials
1. Buckets: names from pages, scripts, the map and error pages.
   aws s3 ls s3://NAME --no-sign-request
   curl "https://storage.googleapis.com/storage/v1/b/NAME/iam/testPermissions?permissions=storage.objects.list&permissions=storage.objects.create"
     (says what you may do, and changes nothing)
   curl "https://ACCOUNT.blob.core.windows.net/CONTAINER?restype=container&comp=list"
   Is it theirs? The name alone proves nothing: find a page of theirs that uses it.
2. Azure SAS links (?sv=...&sp=...&sig=...): sp has the rights (r read, l list, w write, d delete), se the end, sr what it
   covers: c is a whole container. A link for one file that opens all of them is the bug.
3. Cognito, ids in the scripts (REGION:UUID is an identity pool):
   aws cognito-identity get-id --identity-pool-id REGION:UUID --region REGION --no-sign-request
   aws cognito-identity get-credentials-for-identity --identity-id ID --region REGION --no-sign-request
   Guest credentials are by design; what they can read is the question. User pool: can a stranger sign up where the site
   has no sign-up, or write an attribute the app trusts (custom:role, email)?
4. Firebase: curl "https://PROJECT.firebaseio.com/.json?shallow=true"; also PROJECT-default-rtdb.REGION.firebasedatabase.app;
   https://firestore.googleapis.com/v1/projects/PROJECT/databases/(default)/documents/COLLECTION;
   https://firebasestorage.googleapis.com/v0/b/BUCKET/o. Try again as a user who just signed up.
5. Metadata through SSRF: ssrf. Pipelines that take a role: ci-cd. Names that point nowhere: subdomain-takeover.

Whose are they?
   aws sts get-caller-identity (needs no right)   az account show   gcloud auth list
   A found key may be bait (a canary token): then this one call raises the owner's alarm. Note the time and tell the user.
   Google token: curl "https://oauth2.googleapis.com/tokeninfo?access_token=TOKEN"

With leave: one step up (read the policies, match them with this)
- AWS: aws iam get-account-authorization-details, or list-attached-user-policies, list-user-policies, get-policy-version.
  Alone enough: iam:CreatePolicyVersion, SetDefaultPolicyVersion (an older, wider version), AttachUserPolicy,
  PutUserPolicy, AddUserToGroup, CreateAccessKey or UpdateLoginProfile for somebody else, lambda:UpdateFunctionCode,
  ssm:SendCommand. iam:UpdateAssumeRolePolicy with sts:AssumeRole.
  iam:PassRole with lambda:CreateFunction and a way to run it, ec2:RunInstances or cloudformation:CreateStack.
  Roles whose trust has "AWS": "*", or another company's account without sts:ExternalId.
- Google: iam.serviceAccounts.getAccessToken, serviceAccountKeys.create, actAs with a new VM or function,
  resourcemanager.projects.setIamPolicy, iam.roles.update, cloudbuild.builds.create.
- Azure: Owner, User Access Administrator; Virtual Machine Contributor (runs commands as the machine's identity); owner of
  an app registration (adds a secret to it); Automation Contributor.
Tools: prowler or scout (reads only); pacu's iam__privesc_scan only checks, its other modules change things.

Proof
- Bucket or database: the list and one file that should be private, shortened. A right to write: show the right, or write
  one file with a harmless name if the program allows it. Roles: the policy's text and the path, not the takeover.

Do not report
- A bucket of public pictures, a Firebase apiKey (but see AIza in api-key-leaks) or a Cognito client id (made to be public), guest credentials that can
  do nothing, AccessDenied with a bucket's name in it.
