---
name: openshift-rancher
description: "OpenShift and Rancher on top of Kubernetes: extra API, SCCs, routes, builds, and one management token for many clusters. Use when you see *.apps.NAME, oauth-openshift, sha256~ tokens, or /v3/clusters and token-xxxxx:."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# OpenShift and Rancher

Everything in kubernetes applies. This is what they add.

OpenShift
- Known by API groups route.openshift.io, security.openshift.io, or the host oauth-openshift.apps.NAME.
- Who am I: curl -sk -H "Authorization: Bearer $T" https://API:6443/apis/user.openshift.io/v1/users/~
- SCC decides what a pod may do. oc get scc -o yaml: allowPrivilegedContainer, allowHostDirVolumePlugin, allowHostPID, allowHostNetwork, runAsUser RunAsAny, and who is in users and groups or has "use" by role. system:authenticated in
  privileged or anyuid = every user reaches the node.
- kubectl auth can-i create builds.build.openshift.io -n NS , and buildconfigs: a build is own code in the cluster with the builder account, which may push images others run.
- oc get routes -A: consoles without tls, or open to the internet. oc get oauth cluster -o yaml: an identity provider that lets everybody in, mappingMethod add.
- The inner registry: image-registry.openshift-image-registry.svc:5000. May every project pull from every other?

Rancher
- /v3 with Authorization: Bearer token-xxxxx:SECRET. Reads: /v3/users?me=true, /v3/clusters, /v3/tokens (your own; ttl 0 never ends), /v3/cloudcredentials, /v3/clusterroletemplatebindings.
- generateKubeconfig on a cluster gives its login: so one Rancher admin token is every cluster. Who has it? Is it in a CI system?
- Fleet: GitRepo objects. Who can write that repository runs code on all clusters it targets (gitops).
- CVEs by version from /v3/settings/server-version.

Never: start builds, pods or kubeconfigs on a live cluster without leave. Show rights with can-i and the rule's line.
Do not report: a user's own tokens, a route that is meant to be public.
Fix: restricted-v2 for everybody, groups instead of system:authenticated, builds only where needed, short tokens, Rancher on an inner network with a second factor.
