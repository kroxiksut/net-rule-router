/// Whether every requested layer answered the enumeration.
///
/// The legacy enumeration returns partial rows when at least one layer
/// answered. Such rows remain useful for cleanup but cannot establish full
/// read-back coverage.
pub(crate) fn coverage(answered: usize, total: usize) -> &'static str {
    if total > 0 && answered == total {
        "complete"
    } else {
        "unknown"
    }
}

/// Whether the caller may use the rows returned by enumeration.
pub(crate) fn may_return_rows(answered: usize, total: usize, complete: bool) -> bool {
    answered > 0 && (!complete || answered == total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_partial_layer_enumeration_is_unknown() {
        assert_eq!(coverage(7, 8), "unknown");
    }

    #[test]
    fn only_a_complete_nonempty_enumeration_is_complete() {
        assert_eq!(coverage(8, 8), "complete");
        assert_eq!(coverage(0, 8), "unknown");
        assert_eq!(coverage(0, 0), "unknown");
    }

    #[test]
    fn a_partial_readback_cannot_satisfy_a_complete_request() {
        assert!(may_return_rows(7, 8, false), "cleanup can use partial rows");
        assert!(
            !may_return_rows(7, 8, true),
            "verification needs every layer"
        );
        assert!(may_return_rows(8, 8, true));
        assert!(!may_return_rows(0, 8, true));
    }
}
