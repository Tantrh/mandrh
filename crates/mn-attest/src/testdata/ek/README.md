# EK certificate fixtures

* **Author:** Sarvex Jatasra (`sarvex.jatasra@gmail.com`)
* **Version:** `0.0.1`
* **Status:** Active
* **Standard:** ASD-STE100 Issue 9

| File | Source |
| :--- | :--- |
| `intel_ek.der` | [`go-tpm-kit`](https://github.com/loicsikidi/go-tpm-kit) test data, `BSD-3-Clause`, see `LICENSE.go-tpm-kit` |
| `intel_intermediate.der` | `https://upgrades.intel.com/content/CRL/ekcert/SPTHEPIDPROD_EK_Platform_Public_Key.cer` |
| `google_ek.der` | [`go-tpm-tools`](https://github.com/google/go-tpm-tools) test data, `Apache-2.0` |
| `google_intermediate.der` | `https://pki.goog/cloud_integrity/tpm_ek_intermediate_3.crt` |

The roots are in `../../roots`. Intel publishes `EKRootPublicKey.cer` beside the intermediate.
Google publishes `https://pki.goog/cloud_integrity/tpm_ek_root_1.crt`.

The files in `synthetic` are `OpenSSL` output with discarded keys. They test `P-384` and the policy refusals.
