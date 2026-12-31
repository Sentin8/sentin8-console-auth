<!--
SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
SPDX-License-Identifier: Apache-2.0
-->

# Sentin8:Console:Auth - Business Requirements & Functionality

> Audience: product owners, business analysts, and anyone evaluating what
> this component **does for the business**. For architecture read
> `README.md`; for wire-level detail read `DESIGN.md`.

## 1. Business Purpose

- Operators reach the development database console with the same platform
  identity they use everywhere else, instead of a separate console
  password.
- The platform's security posture stays uniform: no service, console or
  environment is exempted to make one convenience tool work.
- The console remains a convenience plane with no authority of its own: it
  cannot mint identity, cannot widen access, and cannot be reached from
  the network.

## 2. Business Scope (What the Service Provides)

| Capability | Business meaning |
|---|---|
| Platform sign-in for the console | One identity, one set of credentials across every operator surface |
| Session persistence | A signed-in operator stays signed in for a working session |
| Seamless console access | The operator lands in the database console without a second login |
| Uniform posture | The console rides the same security profile as the rest of the fleet |
| Loopback-only exposure | The console is never reachable from the network |
| No static console credential | There is no console password to leak, share or rotate |

**What the service does NOT own (business boundary):**

| Concern | Owner |
|---|---|
| Who an operator is, and proving it | Sentin8:Auth |
| What an operator may do on platform services | Shield policy |
| The console's own user list and preferences | pgAdmin |
| Database authentication | The certificate identity (PostgreSQL) |
| Network exposure of the console | This component (it keeps it on loopback) |

## 3. Business Capabilities

| Area | Business rule |
|---|---|
| Sign-in | An operator with a valid platform account can sign in; an operator without one cannot |
| Session | A session lasts a working day, then requires a fresh sign-in |
| Access | A signed-in operator reaches the console; an anonymous request is redirected to sign-in |
| Exposure | Only a local browser on the same machine can reach the console |
| Credentials | No console password exists to be shared, phished or left in a file |

## 4. Business Events (Outbound)

None. This component is a request-path front and emits no domain events.
The authorization and token issuance it triggers are recorded by
Sentin8:Auth as the audit trail.

## 5. Business Rules & Invariants

1. The console identity is always an identity Sentin8:Auth vouched for.
2. No console password can sign in, in any configuration. The bootstrap
   credential pgAdmin requires at first boot is unreachable (its auth
   source is disabled).
3. The console never relaxes the fleet's security posture.
4. The console is unreachable except from the local machine.
5. An unauthenticated request never reaches the console application.
6. Losing a session costs a re-login, never a credential reset.

## 6. Target-User Roles & Use Cases

| Role | Uses it to |
|---|---|
| Platform operator / developer | Open the dev database console and inspect the platform database |
| Security reviewer | Confirm the console holds no credential of its own and grants no extra access |

## 7. KPIs / Success Criteria

- Sign-in completes in one redirect round trip.
- A signed-in operator never sees a credentials prompt inside the console.
- Zero static console credentials exist on disk or in configuration.
- The console never answers on a network interface.

## 8. Dependencies & Reliance on Other Services

| Dependency | Business reliance |
|---|---|
| Sentin8:Auth | Supplies the identity; without it nobody can sign in |
| Sentin8:Proxy / platform CA | Carries the browser's leg to Sentin8:Auth |
| PostgreSQL certificate identity | The console's own database access, unchanged by this component |

## 9. Acceptance Criteria

1. An operator signs into the console with a platform account and reaches
   the database list without a second credential.
2. A request without a session is redirected to sign-in, never proxied.
3. A request to the console's port from another machine fails.
4. No usable console password exists anywhere in the tree.
5. The fleet's security profile is unchanged; no client is exempted.
6. The identity asserted to the console matches the operator's platform
   email.
7. The pre-registered database server is visible to the signed-in operator
   without any extra grant.

## 10. Open Business Questions

- Should signing out of the console also sign the operator out of
  Sentin8:Auth?
- Should the console be offered to tenant operators, or stay a
  platform-operator tool?
