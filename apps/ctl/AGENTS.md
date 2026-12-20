# nrr-ctl — local automation client

Keep the command surface explicit and limited to typed product operations. Output is one versioned JSON response on stdout, with stable exit codes and fixed error codes. Raw operating-system errors, secrets, private paths and unapproved user data must not appear in the response. Do not treat unavailable status as an absent service or a healthy enforcement state.

Service-manager reads use the existing platform port. IPC features must use the existing authenticated local transport and a dedicated, explicitly allowlisted client profile. The service owns authorization and caller scoping. Do not accept an arbitrary principal, endpoint, IPC operation or serialized request from the command line. Do not automatically elevate, suppress integrity warnings or change protection to make a diagnostic succeed.

Any future setting mutation must use the same validated, authorized and audited product operation as the interactive clients, with service-side review and revision checks. Tests must cover denied operations, concurrent edits, stale requests and partial failures. The command-line client must not implement enforcement or write service-owned state directly.
