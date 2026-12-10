# zbus 6.6.0 local hardening

This directory is a local copy of zbus 6.6.0, distributed under the MIT license in `LICENSE`. It is prepared for the browser peer verifier but is not yet linked into the product; it remains separate from the product's MPL-2.0 code.

The local changes bound a D-Bus message to 64 KiB, bound the authentication buffer to 4096 bytes and received authentication descriptors to 16, and reject a line feed without a preceding carriage return. These limits intentionally fail closed; the changes must be re-evaluated when updating the dependency. The experimental patch and validation are retained in the task evidence directory.

On Linux, the `nrr-browser-verifier` feature permits at most one outgoing descriptor per send and gives `recvmsg` no room for incoming control data, so the kernel discards incoming rights before installing them. The Linux receive path requests atomic close-on-exec and rejects ancillary truncation.
