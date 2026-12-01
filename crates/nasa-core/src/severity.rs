/// Triage severity assigned to a [`crate::Finding`] or a share's ACL audit
/// result.
///
/// Ordered from most to least urgent: `Black` findings (e.g. plaintext
/// credentials) demand immediate attention, `Red` findings are serious
/// excessive-privilege or secret exposures, `Yellow` findings are worth a
/// manual look, and `Green` findings are informational only.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum Severity {
    /// Informational only; no action required.
    Green,
    /// Worth a manual look during the engagement.
    Yellow,
    /// Serious excessive-privilege or secret exposure.
    Red,
    /// Immediate attention required (e.g. plaintext credentials).
    Black,
}

#[cfg(test)]
mod tests {
    use super::Severity;

    #[test]
    fn severity_orders_from_green_to_black() {
        let mut levels = [
            Severity::Black,
            Severity::Green,
            Severity::Red,
            Severity::Yellow,
        ];
        levels.sort();
        assert_eq!(
            levels,
            [
                Severity::Green,
                Severity::Yellow,
                Severity::Red,
                Severity::Black
            ]
        );
    }
}
