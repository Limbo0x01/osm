---
name: kubernetes
description: "Kubernetes and container testing. Use when a target shows a Kubernetes API, a kubelet, etcd or a dashboard, or you have a service account token, a kubeconfig or a shell in a pod or container."
metadata:
  user-invocable: "true"
  credit: "written for osm, with ideas from claude-red (MIT), see LICENSES"
---

# Kubernetes

Read, don't change: no new pods, role bindings or writes on a node, unless the user says so. Nodes, the API server and the
cloud behind them may be outside the scope: check each address first.

From outside
1. API server (6443, 443, 8443): curl -sk https://HOST:6443/version answers everybody, that is normal. Then
   /api/v1/namespaces and /api/v1/secrets?limit=1: a 403 that names system:anonymous is the healthy answer, a list is the bug.
2. Kubelet (10250): curl -sk https://HOST:10250/pods without a token gives a PodList? Then commands mostly run too; one id, in one pod:
   curl -sk -X POST https://HOST:10250/run/NAMESPACE/POD/CONTAINER -d cmd=id   10255 is the old read-only port.
3. etcd (2379): etcdctl --endpoints=http://HOST:2379 get / --prefix --keys-only --limit=5: all secrets lie in there.
4. Dashboards (Kubernetes, Argo CD, Rancher, Grafana) without a login; kubeconfig files and tokens in repositories and
   images (api-key-leaks).
5. SSRF in an app that runs in a cluster: the kubelet and the cloud's metadata are near (ssrf).

With a token (in a pod: D=/var/run/secrets/kubernetes.io/serviceaccount; the files token, namespace, ca.crt)
1. Who am I: kubectl auth whoami. What may it do? kubectl auth can-i --list -n NAMESPACE (your own). Without kubectl:
   curl -s --cacert $D/ca.crt -H "Authorization: Bearer $(cat $D/token)" -H 'Content-Type: application/json' \
     https://$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT/apis/authorization.k8s.io/v1/selfsubjectrulesreviews \
     -d '{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectRulesReview","spec":{"namespace":"default"}}'
2. Rights that lead to more, often to the whole cluster:
   - secrets: get, and also list or watch (the list has the values in it)
   - create pods, deployments, jobs, daemonsets: a pod can take any service account of its namespace, and the node
     if nothing forbids privileged ones; pods/exec; serviceaccounts/token
   - nodes/proxy, even with only get: commands through the kubelet
   - escalate or bind on roles, impersonate, and * in verbs or resources
3. Who has them: kubectl get clusterrolebindings -o json | jq -r '.items[] | select(.roleRef.name=="cluster-admin") | .subjects[]?'

In a container: is the way to the node open?
- grep CapEff /proc/self/status (then capsh --decode=VALUE): all bits set means privileged; cap_sys_admin, cap_sys_ptrace,
  cap_sys_module are enough with little else.
- ls -la /var/run/docker.sock /run/containerd/containerd.sock; mount and /proc/self/mountinfo for folders of the host.
- ps aux shows the node's processes: hostPID. Then ls /proc/1/root/ shows its disk.
- The cloud's role of the node: cloud-misconfiguration.
- ingress-nginx before 1.11.5, or 1.12.0: CVE-2025-1974, code through its admission webhook from the pod network.

Proof
- The list of rights plus one harmless read that needs them: names of secrets, not their values. For a node: its hostname
  (cat /proc/1/root/etc/hostname), not /etc/shadow. For the kubelet: id in one pod.

Do not report
- /version, /healthz, /livez or a 403 for system:anonymous. An open port alone.
- A mounted token that may do nothing but ask for its own rights. Root in a container, without a way out.

## Also: EKS, more rights, policy engines
- EKS: who may edit the ConfigMap kube-system/aws-auth makes any AWS role admin; newer: aws eks list-access-entries --cluster-name C. Roles for service accounts: the trust
  needs a condition on ...:sub; without one every pod can take the role.
- Rights that are ways up: pods/ephemeralcontainers, pods/attach, write on mutatingwebhookconfigurations, certificatesigningrequests/approval.
- Kyverno or Gatekeeper may answer any pod: a made-up AdmissionReview to kyverno-svc.kyverno.svc/mutate can return values the policy puts in. Complete requests only, an
  incomplete one can crash it.
- Argo CD, Flux, Tekton: gitops. OpenShift, Rancher: openshift-rancher. HashiCorp Vault: vault.
