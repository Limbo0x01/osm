---
name: gitops
description: "Argo CD, Flux, Tekton, Crossplane: who can change what the cluster runs. Use when you see argocd, /api/v1/applications, ApplicationSet, flux-system, GitRepository, EventListener or a cluster that deploys from Git."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# GitOps: deployment from a repository

Who may write to the repository, or to the objects that point to it, runs code in the cluster with the deployer's rights, usually all.

Argo CD
- /api/version answers to everybody. curl -sk https://H/api/v1/applications without a token: a list = guests may read.
- By version: CVE-2022-29165, any user without a login (when anonymous is on): 2.1.15, 2.2.9, 2.3.4. CVE-2023-22482: 2.3.13, 2.4.19, 2.5.6. CVE-2022-24348: 2.1.9, 2.2.4.
- argocd-rbac-cm: policy.default role:admin? exec allowed? admin account still on? Dex or SSO: which groups?
- AppProject: sourceRepos "*" and destinations "*" = a user of one team deploys anywhere. clusterResourceWhitelist "*".
- Secrets with the label argocd.argoproj.io/secret-type: logins of repositories and other clusters. Who may read them (kubectl auth can-i get secrets -n argocd)?
- ApplicationSet with a pull request or SCM generator: does a stranger's branch name or values get into the template? Is a pull request deployed?

Flux
- The source-controller serves the fetched repositories inside the cluster without a login (.status.artifact.url of a GitRepository): any pod can read them. flux-system has deploy keys and sops keys.
- Create on Kustomization or HelmRelease: as which service account does it run? Without --no-cross-namespace-refs and a default account: cluster-admin.

Tekton: an EventListener without an interceptor secret starts pipelines for everybody; $(params.X) from the request inside a script is command-injection.
Crossplane: a claim in a namespace makes the provider act with its own cloud rights.

The repository itself: who can push to the branch, are reviews needed, secrets in values.yaml (api-key-leaks), ci-cd.

Never: sync, create or change an application in a live cluster. Show the right (can-i, the rule's line), or try it in a copy.
Fix: no guests, projects with fixed repositories and name spaces, own service account per team, protected branches, secrets outside of Git.
