# Secure ABAC Demo

A minimal Attribute-Based Access Control (ABAC) demonstration built in .NET 8. The system is split into:

- **Abac.Admin** — Policy Administration Point (PAP): Razor Pages UI to edit, sign and publish policies.
- **Abac.Demo** — Policy Enforcement Point (PEP) + Policy Decision Point (PDP): demo API protecting endpoints and evaluating policies.
- **Secure.Abac.*** — shared libraries: policy model, PDP engine, attribute providers (PIPs), crypto helpers, and storage.

## Features

- JSON-based policy bundles (supporting combining algorithms and expressive rule trees).
- RSA signatures for policy integrity (RS256).
- Runtime attribute providers: user, resource, environment, action.
- File-backed policy store (single-file or directory per-tenant).
- Audit as append-only JSONL for all decisions.
- Demo login endpoints that generate claims for testing.

## Quick start (local)

 Clone repository:
```bash
git clone https://github.com/<yourusername>/secure-abac-demo.git
cd secure-abac-demo

## Usage guide

1. Login to Admin UI

 - Navigate to /login/admin

 - This creates a signed session for editing and publishing policies.

2. Edit and publish a policy

 - Go to Policies → New Policy.

 - Define rules such as:

{
  "target": { "action": "read" },
  "rules": [
    { "attr": "user.role", "op": "equals", "value": "manager" },
    { "attr": "resource.owner", "op": "equals", "value": "user.id" }
  ],
  "effect": "Permit"
}


 - Click Sign & Publish to persist the policy bundle with a valid RSA signature.

3. Test authorization in the Demo API

 - Use /login/{role} (e.g. /login/admin or /login/user) to simulate different identities.

 - Access protected endpoints such as:

 - /data/confidential

 - /data/public

 - /data/tenant/{id}

 - Each request will be evaluated by the PDP engine against the current policy.
