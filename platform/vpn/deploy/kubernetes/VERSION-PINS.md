# Deployment version pins

Verified on 2026-07-23:

| Component | Pin | Reason |
| --- | --- | --- |
| Kubernetes | `v1.36.3` | Current supported v1.36 patch; all workload manifests use stable APIs available in v1.36. |
| kubeadm config | `kubeadm.k8s.io/v1beta4` | The only supported kubeadm configuration API in Kubernetes v1.36. |
| Helm | `v4.2.3` | Current Helm 4 patch release; built with Kubernetes v1.36 client libraries. |
| Helm chart API | `v2` | Current application chart API. |

The site must mirror and verify the exact OS packages, container runtime, CNI,
Kubernetes images, and Helm binary before the air-gapped installation. Patch
upgrades require a new reviewed lock manifest and the same validation and
failure tests; never silently substitute `stable` or `latest`.

Primary references:

- <https://github.com/kubernetes/kubernetes/releases/tag/v1.36.3>
- <https://kubernetes.io/docs/reference/config-api/kubeadm-config.v1beta4/>
- <https://kubernetes.io/docs/setup/production-environment/tools/kubeadm/high-availability/>
- <https://github.com/helm/helm/releases/tag/v4.2.3>
- <https://helm.sh/docs/topics/version_skew/>
