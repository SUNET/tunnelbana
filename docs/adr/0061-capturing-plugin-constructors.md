# ADR 0061: Capturing frontend and backend constructors

**Status:** Accepted
**Date:** 2026-11-30
**Extends:** [0060](0060-reusable-runtime-local-authentication.md)

## Context

Frontend and backend registry entries accepted function pointers, while
microservice constructors already supported capturing closures. Downstream
plugins need initialized application services such as database connections,
protocol stores, signing keys and policy clients. Function pointers forced
those services into global state or required applications to bypass
configuration-driven proxy assembly. This is also the use case in
[SUNET/tunnelbana#42](https://github.com/SUNET/tunnelbana/issues/42).

## Decision

Store frontend and backend constructors as
`Arc<dyn Fn(&BuildContext) -> Result<Box<dyn Plugin>> + Send + Sync + 'static>`,
with the corresponding concrete plugin trait in each registry. Make
`register_frontend` and `register_backend` generic over the closure, matching
`register_microservice`.

The application owns service initialization and captures cloneable handles,
including SeaORM connections, in the constructor. Constructors remain
synchronous; asynchronous initialization happens before registration, and
protocol operations use the resulting services asynchronously.

Keep existing registration and construction ordering. Registering a type again
replaces its constructor. The reusable runtime still registers built-ins first,
configured Python services second, and application extensions last. Function
items remain valid without wrapping or changes to built-in registrations.

## Alternatives considered

Global service locators hide ownership and couple independently assembled
proxies. Adding database-specific fields to `BuildContext` would make the core
responsible for application infrastructure. Requiring manual plugin assembly
would discard the existing configuration and override workflow. Capturing
closures provide explicit ownership without those changes.

## Consequences and validation

Applications can extend or replace configured plugins using shared services.
Captured values must satisfy the constructor's thread-safety and lifetime
bounds; the registry retains them for as long as it retains the constructor.
This changes dependency construction, not the authority of native plugins,
which remain trusted application code.

[Registry tests](../../crates/tunnelbana-core/src/plugin.rs) exercise captured
state, cloning it during repeated construction, and replacement for both plugin
kinds. Existing built-in function registrations and the custom application
continue to compile. Usage is documented in
[writing a plugin](../src/writing-a-plugin.md#shared-oidc-storage-and-policy-context).
