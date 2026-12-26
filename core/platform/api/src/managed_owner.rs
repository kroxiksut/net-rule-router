//! Read-only OS verification of a proposed managed-policy owner.

use nrr_domain::user_principal::UserPrincipal;

use crate::PlatformError;

/// Verify that the exact principal identifies an eligible OS user now.
/// A successful lookup does not grant administrative authority or prove that
/// the account can log in. Unknown, unsupported and ambiguous identities fail.
pub trait ManagedOwnerVerifier: Send + Sync {
    fn verify_managed_owner(&self, owner: &UserPrincipal) -> Result<(), PlatformError>;
}
